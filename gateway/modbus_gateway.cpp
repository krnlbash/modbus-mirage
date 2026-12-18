// modbus_gateway.cpp - Level 2: Access Control Layer
//
// A Modbus TCP proxy that sits between clients (modbus_toolkit or a real
// operator) and the backend PLC (track_sim). It parses each request at the
// wire-protocol level and enforces a whitelist:
//
//   1. Reads (function codes 1-4) are allowed from anyone.
//   2. Writes (function codes 5,6,15,16) are allowed ONLY from a trusted
//      source IP.
//   3. Even the trusted IP may only write within specific register/coil
//      ranges - SYSTEM_MODE, WATCHDOG, OPERATOR_LOCKOUT, and ALARM_SILENCED
//      stay protected regardless of who's asking.
//
// Denied requests get a real Modbus exception response (not a silent drop),
// so a client-side tool like modbus_toolkit can distinguish "rejected by
// policy" from "server is down". The wire helpers live in modbus_wire.h and
// the policy in policy.h, both shared with the Level 3 detection gateway.

#include "modbus_wire.h"
#include "policy.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cstdarg>
#include <cerrno>
#include <ctime>
#include <csignal>
#include <atomic>
#include <string>
#include <vector>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {

using namespace mbwire;
using policy::Decision;

std::atomic<bool> g_running{true};
void handle_stop(int) { g_running = false; }
void install_stop_handler(int signo) {
    struct sigaction sa{};
    sa.sa_handler = handle_stop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // no SA_RESTART: let Ctrl-C interrupt accept()
    sigaction(signo, &sa, nullptr);
}

void log_event(const char *fmt, ...) {
    char timebuf[32];
    time_t t = time(nullptr);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tmv);
    printf("[%s] ", timebuf);
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
    fflush(stdout);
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
        log_event("Failed to reach backend %s:%d", backend_host, backend_port);
        close(client_sock);
        return;
    }

    std::vector<uint8_t> req;
    while (read_modbus_frame(client_sock, req)) {
        uint8_t func; uint16_t addr, qty;
        if (!parse_request(req, func, addr, qty)) {
            if (req.size() >= 8) {
                log_event("DENY   %-15s FC=%-2u reason=short-frame", peer_ip.c_str(), req[7]);
                auto resp = build_exception(req, EXC_ILLEGAL_DATA_VALUE);
                send_full(client_sock, resp.data(), resp.size());
            }
            continue;
        }

        Decision d = policy::evaluate(func, addr, qty, peer_ip);
        switch (d) {
            case Decision::ALLOW: {
                log_event("ALLOW  %-15s FC=%-2u addr=%-5u qty=%-3u", peer_ip.c_str(), func, addr, qty);
                if (!send_full(backend_sock, req.data(), req.size())) goto done;
                std::vector<uint8_t> resp;
                if (!read_modbus_frame(backend_sock, resp)) goto done;
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_UNTRUSTED_IP: {
                log_event("DENY   %-15s FC=%-2u addr=%-5u qty=%-3u reason=untrusted-ip", peer_ip.c_str(), func, addr, qty);
                auto resp = build_exception(req, EXC_ILLEGAL_FUNCTION);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_ADDRESS: {
                log_event("DENY   %-15s FC=%-2u addr=%-5u qty=%-3u reason=out-of-range", peer_ip.c_str(), func, addr, qty);
                auto resp = build_exception(req, EXC_ILLEGAL_DATA_ADDRESS);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
            case Decision::DENY_UNKNOWN_FUNCTION: {
                log_event("DENY   %-15s FC=%-2u reason=unknown-function", peer_ip.c_str(), func);
                auto resp = build_exception(req, EXC_ILLEGAL_FUNCTION);
                send_full(client_sock, resp.data(), resp.size());
                break;
            }
        }
    }

done:
    close(backend_sock);
    close(client_sock);
    log_event("Connection from %s closed", peer_ip.c_str());
}

} // namespace

int main(int argc, char **argv) {
    const char *listen_addr = "127.0.0.1";
    int listen_port = 15021;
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

    log_event("modbus_gateway (Level 2) listening on %s:%d -> backend %s:%d",
               listen_addr, listen_port, backend_host, backend_port);
    log_event("Policy: reads open to all; writes require trusted IP + in-range address");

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
        log_event("Connection from %s", ipbuf);

        handle_client(client_sock, std::string(ipbuf), backend_host, backend_port);
    }

    close(server_sock);
    log_event("modbus_gateway shutting down");
    return 0;
}
