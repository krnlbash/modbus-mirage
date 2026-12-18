// modbus_wire.h
//
// Shared Modbus TCP wire helpers used by both gateway variants (Level 2
// access control and Level 3 detection). Header-only and dependency-free (no
// libmodbus) because the gateways deliberately read and write raw Modbus TCP
// frames so they can inspect and selectively forward individual requests.

#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <sys/socket.h>

namespace mbwire {

// Standard Modbus exception codes (per the Modbus spec).
constexpr uint8_t EXC_ILLEGAL_FUNCTION     = 0x01;
constexpr uint8_t EXC_ILLEGAL_DATA_ADDRESS = 0x02;
constexpr uint8_t EXC_ILLEGAL_DATA_VALUE   = 0x03;
constexpr uint8_t EXC_SERVER_DEVICE_BUSY   = 0x06;

// Reads exactly `want` bytes, looping over short reads. False on disconnect.
inline bool recv_full(int sock, uint8_t *buf, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = recv(sock, buf + got, want - got, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

inline bool send_full(int sock, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sock, buf + sent, len - sent, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

// Reads one full Modbus TCP frame (MBAP header + PDU). False on disconnect.
inline bool read_modbus_frame(int sock, std::vector<uint8_t> &frame) {
    uint8_t head[6];
    if (!recv_full(sock, head, 6)) return false; // txid(2) + proto(2) + length(2)
    uint16_t length = (static_cast<uint16_t>(head[4]) << 8) | head[5];
    frame.assign(head, head + 6);
    frame.resize(6 + length);
    if (length > 0) {
        if (!recv_full(sock, frame.data() + 6, length)) return false;
    }
    return true;
}

// Builds a Modbus exception response mirroring the request's transaction and
// unit id, per the spec's error-response format.
inline std::vector<uint8_t> build_exception(const std::vector<uint8_t> &req, uint8_t exception_code) {
    std::vector<uint8_t> resp(9);
    resp[0] = req[0]; resp[1] = req[1];   // transaction id, copied
    resp[2] = 0x00;   resp[3] = 0x00;     // protocol id, always 0
    resp[4] = 0x00;   resp[5] = 0x03;     // length: unit id + func + exc code
    resp[6] = req[6];                     // unit id, copied
    resp[7] = req[7] | 0x80;              // function code with error bit set
    resp[8] = exception_code;
    return resp;
}

// Extracts (function code, starting address, quantity) from a request PDU.
// Returns false if the frame is too short to contain those fields, so a
// crafted short frame cannot trigger an out-of-bounds read. qty is 1 for the
// single-item writes (FC 5, 6).
inline bool parse_request(const std::vector<uint8_t> &req, uint8_t &func, uint16_t &addr, uint16_t &qty) {
    if (req.size() < 12) return false;
    func = req[7];
    addr = (static_cast<uint16_t>(req[8]) << 8) | req[9];
    if (func == 5 || func == 6) {
        qty = 1;
    } else {
        qty = (static_cast<uint16_t>(req[10]) << 8) | req[11];
    }
    return true;
}

} // namespace mbwire
