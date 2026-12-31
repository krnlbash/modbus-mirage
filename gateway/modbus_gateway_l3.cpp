// modbus_gateway_l3.cpp - Level 3: Detection + Rate Limiting
//
// Builds on the Level 2 access-control gateway. In addition to enforcing the
// same source-IP + function-code + address-range policy (shared via policy.h),
// it adds active defense:
//
//   1. Write rate limiting - a per-source-IP token bucket. Writes beyond the
//      sustained rate / burst are rejected with SERVER_DEVICE_BUSY and raise a
//      rate alert, so a flood of writes cannot be pushed through even from the
//      trusted console.
//   2. Reconnaissance detection - a source that accumulates repeated policy
//      denials, or probes many distinct addresses, within a short rolling
//      window (the signature of modbus_toolkit's probe-acl and fuzz modes) is
//      flagged and quarantined for a cooldown, during which every request from
//      that IP is refused, reads included.
//   3. Structured JSON logging - one JSON object per decision and per alert,
//      so the output pipes straight into jq or a SIEM.
//
// Like Level 2 this is single-connection / serial; detection state persists
// per source IP across connections for the life of the process.

#include "modbus_wire.h"
#include "policy.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cerrno>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <chrono>
#include <csignal>
#include <atomic>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {

using namespace mbwire;
using policy::Decision;
using Clock = std::chrono::steady_clock;

// ---- Tunables ----
constexpr double WRITE_TOKENS_PER_SEC = 5.0;   // sustained write rate per IP
constexpr double WRITE_BUCKET_MAX     = 10.0;  // burst size
constexpr int    RECON_WINDOW_SEC     = 10;    // rolling detection window
constexpr int    RECON_DENY_THRESHOLD = 6;     // denials in the window, or
constexpr size_t RECON_ADDR_THRESHOLD = 6;     //   distinct addresses probed
constexpr int    QUARANTINE_SEC       = 30;    // lockout once flagged

struct IpState {
    double            tokens       = WRITE_BUCKET_MAX;
    Clock::time_point last_refill  = Clock::now();
    int               denied       = 0;
    std::set<uint16_t> probed;
    Clock::time_point window_start = Clock::now();
    bool              quarantined  = false;
    Clock::time_point quarantine_until{};
};

std::map<std::string, IpState> g_state;

std::atomic<bool> g_running{true};
void handle_stop(int) { g_running = false; }
void install_stop_handler(int signo) {
    struct sigaction sa{};
    sa.sa_handler = handle_stop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // no SA_RESTART: let Ctrl-C interrupt accept()
    sigaction(signo, &sa, nullptr);
}

std::string now_iso() {
    char buf[32];
    time_t t = time(nullptr);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tmv);
    return buf;
}

// Minimal JSON string escaping for the values we emit (IPs, reasons, details).
std::string jesc(const std::string &s) {
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else o += c;
    }
    return o;
}

// Telemetry is emitted in Elastic Common Schema (ECS) shape so it ingests the
// way production OT telemetry would. The schema is documented in
// docs/telemetry.md and is the contract the ics-detection-lab rules code to.
const char *ecs_prefix =
    "\"event\":{\"module\":\"modbus_mirage\",\"dataset\":\"modbus_mirage.gateway\",";

void jlog_decision(const std::string &ip, unsigned fc, int addr, int qty,
                   const char *decision, const char *reason) {
    const char *act = (fc >= 1 && fc <= 4) ? "modbus-read"
                    : (fc == 5 || fc == 6 || fc == 15 || fc == 16) ? "modbus-write"
                    : "modbus-other";
    const char *outcome = (std::string(decision) == "ALLOW") ? "success" : "failure";
    printf("{\"@timestamp\":\"%s\",%s\"kind\":\"event\",\"category\":[\"network\"],"
           "\"type\":[\"access\"],\"action\":\"%s\",\"outcome\":\"%s\"},"
           "\"source\":{\"ip\":\"%s\"},"
           "\"modbus\":{\"function_code\":%u,\"address\":%d,\"quantity\":%d,"
           "\"decision\":\"%s\",\"reason\":\"%s\"}}\n",
           now_iso().c_str(), ecs_prefix, act, outcome, jesc(ip).c_str(),
           fc, addr, qty, decision, reason);
    fflush(stdout);
}

void jlog_alert(const std::string &ip, const char *type, const std::string &detail,
                const char *action) {
    printf("{\"@timestamp\":\"%s\",%s\"kind\":\"alert\","
           "\"category\":[\"intrusion_detection\"],\"action\":\"%s\",\"outcome\":\"unknown\"},"
           "\"source\":{\"ip\":\"%s\"},"
           "\"modbus\":{\"alert_type\":\"%s\"},\"message\":\"%s\"}\n",
           now_iso().c_str(), ecs_prefix, action, jesc(ip).c_str(),
           type, jesc(detail).c_str());
    fflush(stdout);
}

void jlog_info(const std::string &detail) {
    printf("{\"@timestamp\":\"%s\",%s\"kind\":\"event\",\"action\":\"gateway-info\"},"
           "\"message\":\"%s\"}\n",
           now_iso().c_str(), ecs_prefix, jesc(detail).c_str());
    fflush(stdout);
}

void refill(IpState &st) {
    auto now = Clock::now();
    double elapsed = std::chrono::duration<double>(now - st.last_refill).count();
    st.tokens = std::min(WRITE_BUCKET_MAX, st.tokens + elapsed * WRITE_TOKENS_PER_SEC);
    st.last_refill = now;
}

void roll_window(IpState &st) {
    auto now = Clock::now();
    if (std::chrono::duration_cast<std::chrono::seconds>(now - st.window_start).count() >= RECON_WINDOW_SEC) {
        st.window_start = now;
        st.denied = 0;
        st.probed.clear();
    }
}

int connect_backend(const char *host, int port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, host, &addr.sin_addr);
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }
    return sock;
}

void handle_client(int client_sock, const std::string &peer_ip, const char *backend_host, int backend_port) {
    int backend_sock = connect_backend(backend_host, backend_port);
    if (backend_sock < 0) {
        jlog_info("backend unreachable");
        close(client_sock);
        return;
    }

    IpState &st = g_state[peer_ip];
    std::vector<uint8_t> req;

    while (read_modbus_frame(client_sock, req)) {
        uint8_t func; uint16_t addr, qty;
        if (!parse_request(req, func, addr, qty)) {
            if (req.size() >= 8) {
                jlog_decision(peer_ip, req[7], -1, -1, "DENY", "short-frame");
                auto resp = build_exception(req, EXC_ILLEGAL_DATA_VALUE);
                send_full(client_sock, resp.data(), resp.size());
            }
            continue;
        }

        auto now = Clock::now();
        roll_window(st);

        // 0. Quarantine: refuse everything (reads included) during cooldown.
        if (st.quarantined) {
            if (now < st.quarantine_until) {
                jlog_decision(peer_ip, func, addr, qty, "DENY", "quarantined");
                auto resp = build_exception(req, EXC_SERVER_DEVICE_BUSY);
                send_full(client_sock, resp.data(), resp.size());
                continue;
            }
            st.quarantined = false; // cooldown elapsed
            jlog_alert(peer_ip, "recon", "quarantine cooldown elapsed", "release");
        }

        Decision d = policy::evaluate(func, addr, qty, peer_ip);
        bool is_write = policy::WRITE_FUNCTION_CODES.count(func) != 0;

        // 1. Rate-limit writes that the baseline policy would otherwise allow.
        if (is_write && d == Decision::ALLOW) {
            refill(st);
            if (st.tokens < 1.0) {
                jlog_decision(peer_ip, func, addr, qty, "DENY", "rate-limited");
                jlog_alert(peer_ip, "rate_limit", "write rate exceeded", "throttle");
                auto resp = build_exception(req, EXC_SERVER_DEVICE_BUSY);
                send_full(client_sock, resp.data(), resp.size());
                continue;
            }
            st.tokens -= 1.0;
        }

        // 2. Recon detection: accumulate denials / distinct probed addresses.
        if (d != Decision::ALLOW) {
            st.denied++;
            st.probed.insert(addr);
            if (!st.quarantined &&
                (st.denied >= RECON_DENY_THRESHOLD || st.probed.size() >= RECON_ADDR_THRESHOLD)) {
                st.quarantined = true;
                st.quarantine_until = now + std::chrono::seconds(QUARANTINE_SEC);
                char detail[128];
                snprintf(detail, sizeof(detail),
                         "%d denials / %zu distinct addrs in %ds window",
                         st.denied, st.probed.size(), RECON_WINDOW_SEC);
                jlog_alert(peer_ip, "recon", detail, "quarantine");
            }
        }

        // 3. Apply the baseline Level 2 decision.
        switch (d) {
            case Decision::ALLOW: {
                jlog_decision(peer_ip, func, addr, qty, "ALLOW", "policy-ok");
                if (!send_full(backend_sock, req.data(), req.size())) goto done;
                std::vector<uint8_t> resp;
                if (!read_modbus_frame(backend_sock, resp)) goto done;
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_UNTRUSTED_IP: {
                jlog_decision(peer_ip, func, addr, qty, "DENY", "untrusted-ip");
                auto resp = build_exception(req, EXC_ILLEGAL_FUNCTION);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_ADDRESS: {
                jlog_decision(peer_ip, func, addr, qty, "DENY", "out-of-range");
                auto resp = build_exception(req, EXC_ILLEGAL_DATA_ADDRESS);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_UNKNOWN_FUNCTION: {
                jlog_decision(peer_ip, func, addr, qty, "DENY", "unknown-function");
                auto resp = build_exception(req, EXC_ILLEGAL_FUNCTION);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
        }
    }

done:
    close(backend_sock);
    close(client_sock);
    jlog_info("connection closed: " + peer_ip);
}

} // namespace

int main(int argc, char **argv) {
    const char *listen_addr = "127.0.0.1";
    int listen_port = 15022;
    const char *backend_host = "127.0.0.1";
    int backend_port = 15020;

    if (argc >= 2) listen_addr = argv[1];
    if (argc >= 3) listen_port = atoi(argv[2]);
    if (argc >= 4) backend_host = argv[3];
    if (argc >= 5) backend_port = atoi(argv[4]);

    int server_sock = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(listen_port);
    inet_pton(AF_INET, listen_addr, &addr.sin_addr);

    if (bind(server_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "bind failed: %s\n", strerror(errno));
        return 1;
    }
    listen(server_sock, 1);

    char start[192];
    snprintf(start, sizeof(start),
             "modbus_gateway_l3 (Level 3) listening on %s:%d -> backend %s:%d; "
             "ACL + write rate limit + recon quarantine; JSON log on stdout",
             listen_addr, listen_port, backend_host, backend_port);
    jlog_info(start);

    install_stop_handler(SIGINT);
    install_stop_handler(SIGTERM);

    while (g_running) {
        struct sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);
        int client_sock = accept(server_sock, (struct sockaddr *)&client_addr, &client_len);
        if (client_sock < 0) {
            if (!g_running) break;
            continue;
        }

        char ipbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, ipbuf, sizeof(ipbuf));
        jlog_info(std::string("connection from ") + ipbuf);

        handle_client(client_sock, std::string(ipbuf), backend_host, backend_port);
    }

    close(server_sock);
    jlog_info("shutting down");
    return 0;
}
