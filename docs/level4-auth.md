# Level 4 - Authenticated gateway (pre-shared key)

Levels 2 and 3 decide trust from the source IP, which is spoofable. Level 4
(`gateway/modbus_gateway_l4.cpp`) replaces that with a cryptographic
challenge-response, so trust no longer depends on the network address.

## Handshake

1. On connect, the gateway sends `NONCE <random-hex>`.
2. The client must reply `AUTH <hex>` where the token is
   `HMAC-SHA256(shared_key, nonce)`.
3. The gateway recomputes the HMAC and, on a match, sends `OK` and begins
   proxying Modbus. On a mismatch (or no reply within a timeout) it logs an auth
   failure and closes.

Only clients holding the shared key authenticate, regardless of source IP. Once
authenticated, writes are still confined to the allowed address ranges (defence
in depth). The SHA-256/HMAC is self-contained (`crypto/sha256.h`) and verified
against published vectors by `crypto_test` in CI.

## Run

```bash
export MIRAGE_L4_KEY=mirage-shared-key
./build/track_sim 127.0.0.1 15020
./build/modbus_gateway_l4 127.0.0.1 15023 127.0.0.1 15020 | tee l4.jsonl
```

```bash
# authenticated client (holds the key): works
./build/modbus_toolkit --l4-key mirage-shared-key 127.0.0.1 15023 enumerate
# attacker without the key: rejected at the handshake, no matter the source IP
./build/modbus_toolkit 127.0.0.1 15023 enumerate
```

The gateway logs auth success/failure as ECS events (`event.action` =
`gateway-auth`), which `ics-detection-lab` turns into an auth-failure-burst
detection.

## What this is and is not

This gateway enforces authentication but does not also run the Level 3
rate-limiting / recon detection; composing authentication and detection in a
single proxy is future work.

This demonstrates authentication beyond IP. It is not production transport
security: there is no TLS, the key is a shared secret, and replay protection is
only the per-connection nonce. A real deployment would use mutual TLS or a VPN.
