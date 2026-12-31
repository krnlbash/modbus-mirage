// Self-test for SHA-256 / HMAC-SHA256 against published vectors. CI runs it.
#include "sha256.h"
#include <cstdio>
#include <string>
int main() {
    std::string sa = crypto::hex(crypto::sha256((const uint8_t*)"abc", 3).data(), 32);
    printf("sha256(abc)    = %s\n", sa.c_str());
    if (sa != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") return 1;

    // RFC 4231 test case 2
    auto m = crypto::hmac_sha256((const uint8_t*)"Jefe", 4,
                                 (const uint8_t*)"what do ya want for nothing?", 28);
    std::string sm = crypto::hex(m.data(), 32);
    printf("hmac(Jefe,...) = %s\n", sm.c_str());
    if (sm != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") return 1;

    printf("crypto self-test OK\n");
    return 0;
}
