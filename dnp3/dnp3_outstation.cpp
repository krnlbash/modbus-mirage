// dnp3_outstation.cpp
//
// Minimal DNP3 TCP outstation (the "PLC" of the DNP3 side). Like Modbus, base
// DNP3 has no authentication: any master that can reach the port can read the
// points or issue control (OPERATE/WRITE) commands. This outstation accepts
// such requests and logs each one as ECS JSON (dataset dnp3.outstation), so the
// same detection pipeline can consume it. Teaching/testbed target only.
//
// Simplified application layer (see dnp3/dnp3_wire.h); the link layer is real.

#include "dnp3_wire.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cerrno>
#include <ctime>
#include <string>
#include <vector>
#include <csignal>
#include <atomic>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {

std::atomic<bool> g_running{true};
void handle_stop(int) { g_running = false; }
void install_stop(int s) {
    struct sigaction sa{};
    sa.sa_handler = handle_stop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(s, &sa, nullptr);
}

std::string now_iso() {
    char b[32]; time_t t = time(nullptr); struct tm tmv; localtime_r(&t, &tmv);
    strftime(b, sizeof(b), "%Y-%m-%dT%H:%M:%S", &tmv); return b;
}
std::string jesc(const std::string &s) {
    std::string o; for (char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += c; } else o += c; } return o;
}
void jlog(const std::string &ip, const char *action, const char *outcome, unsigned func, int index, int value) {
    printf("{\"@timestamp\":\"%s\",\"event\":{\"module\":\"dnp3_mirage\","
           "\"dataset\":\"dnp3.outstation\",\"kind\":\"event\",\"category\":[\"network\"],"
           "\"type\":[\"access\"],\"action\":\"%s\",\"outcome\":\"%s\"},"
           "\"source\":{\"ip\":\"%s\"},"
           "\"dnp3\":{\"function_code\":%u,\"index\":%d,\"value\":%d}}\n",
           now_iso().c_str(), action, outcome, jesc(ip).c_str(), func, index, value);
    fflush(stdout);
}

bool recv_full(int s, uint8_t *b, size_t n) {
    size_t g = 0; while (g < n) { ssize_t r = recv(s, b + g, n - g, 0); if (r <= 0) return false; g += (size_t)r; } return true;
}
bool send_full(int s, const uint8_t *b, size_t n) {
    size_t t = 0; while (t < n) { ssize_t r = send(s, b + t, n - t, 0); if (r <= 0) return false; t += (size_t)r; } return true;
}

bool read_frame(int sock, std::vector<uint8_t> &frame) {
    uint8_t h[10];
    if (!recv_full(sock, h, 10)) return false;         // 8 header + 2 header CRC
    if (h[0] != dnp3::START1 || h[1] != dnp3::START2) return false;
    int len = h[2];
    int app_len = len >= 5 ? len - 5 : 0;
    int blocks = (app_len + 15) / 16;
    int remaining = app_len + 2 * blocks;
    frame.assign(h, h + 10);
    frame.resize(10 + remaining);
    if (remaining > 0 && !recv_full(sock, frame.data() + 10, (size_t)remaining)) return false;
    return true;
}

// Payload (index,value) lives contiguously after the 3-byte app prefix for the
// small single-block control frames this lab uses: frame[13..16].
void parse_payload(const std::vector<uint8_t> &f, int &index, int &value) {
    index = (f.size() >= 15) ? (f[13] | (f[14] << 8)) : -1;
    value = (f.size() >= 17) ? (f[15] | (f[16] << 8)) : -1;
}

int16_t g_points[16] = {0};

void handle_client(int cs, const std::string &ip, uint16_t my_addr) {
    std::vector<uint8_t> req;
    while (read_frame(cs, req)) {
        uint8_t func = dnp3::frame_function(req);
        uint16_t master = (req.size() >= 8) ? (uint16_t)(req[6] | (req[7] << 8)) : 0;
        int index, value; parse_payload(req, index, value);

        std::vector<uint8_t> resp_payload;
        if (func == dnp3::FC_READ) {
            jlog(ip, "dnp3-read", "success", func, -1, -1);   // integrity poll / enumeration
            resp_payload = dnp3::le16((uint16_t)g_points[0]);
        } else if (func == dnp3::FC_DIRECT_OPERATE) {
            if (index >= 0 && index < 16) g_points[index] = (int16_t)value;
            jlog(ip, "dnp3-operate", "success", func, index, value); // unauthenticated control
        } else if (func == dnp3::FC_WRITE) {
            if (index >= 0 && index < 16) g_points[index] = (int16_t)value;
            jlog(ip, "dnp3-write", "success", func, index, value);
        } else {
            jlog(ip, "dnp3-other", "failure", func, -1, -1);
        }
        auto resp = dnp3::build_frame(master, my_addr, 0x44,
                                      dnp3::app_fragment(dnp3::FC_RESPONSE, resp_payload));
        if (!send_full(cs, resp.data(), resp.size())) break;
    }
    close(cs);
}

} // namespace

int main(int argc, char **argv) {
    const char *addr = "127.0.0.1";
    int port = 20000;
    uint16_t my_addr = 10;
    if (argc >= 2) addr = argv[1];
    if (argc >= 3) port = atoi(argv[2]);

    install_stop(SIGINT); install_stop(SIGTERM);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(port);
    inet_pton(AF_INET, addr, &sa.sin_addr);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0) { fprintf(stderr, "bind failed: %s\n", strerror(errno)); return 1; }
    listen(srv, 1);
    printf("{\"@timestamp\":\"%s\",\"event\":{\"module\":\"dnp3_mirage\",\"dataset\":\"dnp3.outstation\","
           "\"kind\":\"event\",\"action\":\"startup\"},\"message\":\"dnp3_outstation on %s:%d (unauthenticated)\"}\n",
           now_iso().c_str(), addr, port); fflush(stdout);

    while (g_running) {
        struct sockaddr_in ca{}; socklen_t cl = sizeof(ca);
        int cs = accept(srv, (struct sockaddr *)&ca, &cl);
        if (cs < 0) { if (!g_running) break; continue; }
        char ip[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &ca.sin_addr, ip, sizeof(ip));
        handle_client(cs, std::string(ip), my_addr);
    }
    close(srv);
    return 0;
}
