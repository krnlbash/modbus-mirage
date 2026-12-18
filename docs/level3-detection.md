# Level 3 - Detection and Rate Limiting Gateway

`gateway/modbus_gateway_l3.cpp` is a drop-in replacement for the Level 2
gateway. It enforces the exact same baseline access-control policy (shared
through `gateway/policy.h`) and adds active defense on top of it.

Where Level 2 answers "is this request allowed?", Level 3 also answers "is this
client behaving like an attacker?" and reacts.

## What it adds over Level 2

### 1. Write rate limiting

Each source IP gets a token bucket: `WRITE_TOKENS_PER_SEC` sustained,
`WRITE_BUCKET_MAX` burst. Every write that the baseline policy would allow
spends one token. When the bucket is empty, the write is rejected with a
`SERVER_DEVICE_BUSY` (0x06) exception and a `rate_limit` alert is logged.

This models a real control: even a trusted operator console has no legitimate
reason to issue hundreds of writes per second, and capping the rate blunts
mass false-data-injection even from inside the trust boundary.

### 2. Reconnaissance detection and quarantine

The gateway keeps a rolling `RECON_WINDOW_SEC` window per source IP, counting
policy denials and the distinct addresses touched. If a client crosses
`RECON_DENY_THRESHOLD` denials **or** `RECON_ADDR_THRESHOLD` distinct probed
addresses in that window, it is quarantined for `QUARANTINE_SEC`.

While quarantined, every request from that IP is refused, reads included, with
`SERVER_DEVICE_BUSY`. This is the direct counter to the `probe-acl` recon that
Level 2 could not stop: mapping the policy boundary now trips an alarm and
locks the source out.

### 3. Structured JSON logging

Every decision and alert is emitted as one JSON object per line on stdout, so
the stream pipes straight into `jq` or a log collector.

| Field | Meaning |
|-------|---------|
| `ts` | ISO-8601 local timestamp |
| `event` | `decision`, `alert`, or `info` |
| `src` | source IP |
| `fc` | Modbus function code (decisions) |
| `addr`, `qty` | target address and quantity (decisions) |
| `action` | `ALLOW` / `DENY` (decisions); `quarantine` / `throttle` / `release` (alerts) |
| `reason` | `policy-ok`, `untrusted-ip`, `out-of-range`, `unknown-function`, `rate-limited`, `quarantined`, `short-frame` |
| `type` | `recon` or `rate_limit` (alerts) |
| `detail` | human-readable context |

## Tunables

All at the top of `gateway/modbus_gateway_l3.cpp`:

```cpp
WRITE_TOKENS_PER_SEC = 5.0   // sustained write rate per IP
WRITE_BUCKET_MAX     = 10.0  // burst size
RECON_WINDOW_SEC     = 10    // rolling detection window
RECON_DENY_THRESHOLD = 6     // denials in the window, or
RECON_ADDR_THRESHOLD = 6     //   distinct addresses probed
QUARANTINE_SEC       = 30    // lockout once flagged
```

## Run it

```bash
./build/track_sim 127.0.0.1 15020                        # backend PLC
./build/modbus_gateway_l3 127.0.0.1 15022 127.0.0.1 15020 | tee l3.log
```

In another terminal, run the recon that Level 2 allowed:

```bash
./build/modbus_toolkit 127.0.0.1 15022 probe-acl
```

Watch the gateway log: after enough denied probes it emits a `recon` alert and
quarantines the source, and subsequent requests from that IP are refused.
Filter the stream with `jq`:

```bash
jq -c 'select(.event=="alert")' l3.log
```

## Limitations (what Level 4 would add)

- Single-connection / serial, like Level 2. Detection state is per source IP
  and persists across connections, but concurrent clients are not handled yet.
- IP-based identity is still spoofable; rate limiting and quarantine are keyed
  on it. A real deployment would bind identity to an authenticated, encrypted
  transport (the planned Level 4).
- Thresholds are static. A production detector would adapt or correlate across
  sources.
