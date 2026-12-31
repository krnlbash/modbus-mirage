// Self-test for the DNP3 CRC and framing. Exits non-zero on failure; run in CI.
#include "dnp3_wire.h"
#include <cstdio>

int main() {
    uint16_t chk = dnp3::crc16(reinterpret_cast<const uint8_t *>("123456789"), 9);
    printf("CRC-16/DNP check = 0x%04X (expected 0xEA82)\n", chk);
    if (chk != 0xEA82) return 1;

    // A built READ frame must start 0x05 0x64 and carry the function code.
    auto f = dnp3::build_frame(10, 1, 0x44, dnp3::app_fragment(dnp3::FC_READ));
    if (f.size() < 13 || f[0] != 0x05 || f[1] != 0x64) { printf("frame header bad\n"); return 1; }
    if (dnp3::frame_function(f) != dnp3::FC_READ) { printf("function decode bad\n"); return 1; }
    printf("framing OK (%zu bytes)\n", f.size());
    return 0;
}
