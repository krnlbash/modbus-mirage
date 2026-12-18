// policy.h
//
// The Level 2 access-control policy, shared by both gateway variants so the
// Level 3 detector enforces exactly the same baseline rules as Level 2.
// (const namespace-scope objects have internal linkage, so including this in
// multiple translation units is safe.)

#pragma once

#include <cstdint>
#include <string>
#include <set>
#include <vector>
#include <utility>

namespace policy {

// Source IPs permitted to issue writes (stand-in for a trusted operator console).
const std::set<std::string> TRUSTED_WRITE_IPS = {"127.0.0.2"};

const std::set<uint8_t> READ_FUNCTION_CODES  = {1, 2, 3, 4};
const std::set<uint8_t> WRITE_FUNCTION_CODES = {5, 6, 15, 16};

// Inclusive [min,max] ranges a trusted client may write.
const std::vector<std::pair<uint16_t,uint16_t>> ALLOWED_WRITE_REG_RANGES  = {{0, 15}};
const std::vector<std::pair<uint16_t,uint16_t>> ALLOWED_WRITE_COIL_RANGES = {{0, 3}, {8, 11}};

enum class Decision { ALLOW, DENY_UNTRUSTED_IP, DENY_ADDRESS, DENY_UNKNOWN_FUNCTION };

inline bool in_any_range(uint16_t addr, uint16_t qty,
                         const std::vector<std::pair<uint16_t,uint16_t>> &ranges) {
    uint16_t last = addr + (qty > 0 ? qty - 1 : 0);
    for (const auto &r : ranges) {
        if (addr >= r.first && last <= r.second) return true;
    }
    return false;
}

inline Decision evaluate(uint8_t func, uint16_t addr, uint16_t qty, const std::string &peer_ip) {
    if (READ_FUNCTION_CODES.count(func))   return Decision::ALLOW;
    if (!WRITE_FUNCTION_CODES.count(func))  return Decision::DENY_UNKNOWN_FUNCTION;
    if (!TRUSTED_WRITE_IPS.count(peer_ip))  return Decision::DENY_UNTRUSTED_IP;
    bool in_range = (func == 5 || func == 15)
        ? in_any_range(addr, qty, ALLOWED_WRITE_COIL_RANGES)
        : in_any_range(addr, qty, ALLOWED_WRITE_REG_RANGES);
    return in_range ? Decision::ALLOW : Decision::DENY_ADDRESS;
}

} // namespace policy
