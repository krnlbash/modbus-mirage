// dnp3_wire.h
//
// Minimal, self-contained DNP3-over-TCP wire helpers: real DNP3 data-link
// framing (0x0564 start, length, control, dest/src, per-block CRC-16/DNP) and
// a deliberately simplified application layer for the lab. No external DNP3
// stack, so it stays dependency-free and CI-buildable like the rest of the
// project. Header-only and socket-free so the framing/CRC can be unit tested.
//
// The link layer is genuine DNP3 (a sniffer keys on 0x0564 + valid CRCs). The
// application fragment is a simplified transport/app-control/function/payload
// layout shared by this project's outstation and master; it is NOT a complete
// DNP3 object model. See docs/dnp3.md.

#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>

namespace dnp3 {

constexpr uint8_t START1 = 0x05, START2 = 0x64;

// Application function codes (subset used by the lab).
constexpr uint8_t FC_READ           = 0x01;
constexpr uint8_t FC_WRITE          = 0x02;
constexpr uint8_t FC_DIRECT_OPERATE = 0x05;
constexpr uint8_t FC_RESPONSE       = 0x81;

// CRC-16/DNP: poly 0x3D65, reflected, init 0x0000, xorout 0xFFFF, check 0xEA82.
inline uint16_t crc16(const uint8_t *d, size_t n) {
    uint16_t crc = 0;
    for (size_t i = 0; i < n; i++) {
        crc ^= d[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? static_cast<uint16_t>((crc >> 1) ^ 0xA6BC)
                            : static_cast<uint16_t>(crc >> 1);
    }
    return static_cast<uint16_t>(~crc & 0xFFFF);
}

inline void append_crc(std::vector<uint8_t> &out, const uint8_t *d, size_t n) {
    uint16_t c = crc16(d, n);
    out.push_back(static_cast<uint8_t>(c & 0xff));
    out.push_back(static_cast<uint8_t>((c >> 8) & 0xff));
}

// Build a full DNP3 link frame carrying `app` as the application fragment:
// header (8 bytes) + header CRC, then the fragment in <=16-byte blocks each
// followed by its CRC.
inline std::vector<uint8_t> build_frame(uint16_t dest, uint16_t src, uint8_t ctrl,
                                        const std::vector<uint8_t> &app) {
    std::vector<uint8_t> hdr = {
        START1, START2, static_cast<uint8_t>(5 + app.size()), ctrl,
        static_cast<uint8_t>(dest & 0xff), static_cast<uint8_t>(dest >> 8),
        static_cast<uint8_t>(src & 0xff),  static_cast<uint8_t>(src >> 8)
    };
    std::vector<uint8_t> f(hdr);
    append_crc(f, hdr.data(), hdr.size());
    for (size_t off = 0; off < app.size(); off += 16) {
        size_t blk = std::min<size_t>(16, app.size() - off);
        f.insert(f.end(), app.begin() + off, app.begin() + off + blk);
        append_crc(f, app.data() + off, blk);
    }
    return f;
}

// Simplified application fragment: transport(0xC0) | app-control(0xC0) | func | payload.
inline std::vector<uint8_t> app_fragment(uint8_t func, const std::vector<uint8_t> &payload = {}) {
    std::vector<uint8_t> a = {0xC0, 0xC0, func};
    a.insert(a.end(), payload.begin(), payload.end());
    return a;
}

inline std::vector<uint8_t> le16(uint16_t v) {
    return { static_cast<uint8_t>(v & 0xff), static_cast<uint8_t>(v >> 8) };
}

// Extract the application function code from a received frame, or 0 if the
// frame is too short / not a DNP3 start. (Lab parser: assumes the fragment
// begins right after the 10-byte header+CRC, transport + app-control + func.)
inline uint8_t frame_function(const std::vector<uint8_t> &f) {
    if (f.size() < 13 || f[0] != START1 || f[1] != START2) return 0;
    return f[12]; // [10]=transport, [11]=app-control, [12]=function
}

} // namespace dnp3
