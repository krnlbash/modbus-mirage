# modbus-mirage

Modbus TCP trusts everybody. There's no login and no encryption, so if you can reach the device, you can change its values.

So I built a fake PLC, attacked it, and then taught two gateways to say no. The first one blocks writes that aren't allowed. The second one also notices when somebody is poking around, and locks them out for a while.

It's a small lab in C++ with [libmodbus](https://libmodbus.org/), and everything runs against the bundled simulator only.

## Why I built it

I wanted something bigger than CTF writeups, where I had to understand one protocol from both sides. I've been interested in radar and air defence since school, so the simulated PLC manages tracks instead of a conveyor belt. That part is only a theme. Real air defence systems don't run on Modbus and this isn't a model of one.

## Architecture

**Level 1: no defenses.** The toolkit talks directly to the simulated PLC.

```mermaid
flowchart TD
    A["modbus_toolkit<br/><i>attacker CLI</i>"] -- "Modbus TCP<br/>no auth · cleartext" --> B["track_sim<br/><i>simulated PLC / HMI</i>"]
    B -- "every write logged<br/>with source IP" --> C[("attack log<br/>stdout")]

    style A fill:#1f2430,stroke:#e06c75,color:#fff
    style B fill:#1f2430,stroke:#61afef,color:#fff
    style C fill:#1f2430,stroke:#98c379,color:#fff
```

**Level 2: access-control gateway.** A proxy now sits in front of the PLC,
enforcing a source-IP + function-code + address-range whitelist on every
write. Reads stay open to anyone.

```mermaid
flowchart TD
    A["modbus_toolkit<br/><i>untrusted attacker</i>"] -- "writes denied<br/>reads allowed" --> G["modbus_gateway<br/><i>ACL enforcement</i>"]
    D["modbus_toolkit --bind-ip<br/><i>trusted console</i>"] -- "writes allowed<br/>within policy" --> G
    G -- "forwarded requests only" --> B["track_sim<br/><i>simulated PLC / HMI</i>"]

    style A fill:#1f2430,stroke:#e06c75,color:#fff
    style D fill:#1f2430,stroke:#98c379,color:#fff
    style G fill:#1f2430,stroke:#e5c07b,color:#fff
    style B fill:#1f2430,stroke:#61afef,color:#fff
```

**Level 3: detection and rate limiting.** The gateway now also watches how
clients behave: it rate-limits writes per source IP and flags reconnaissance
(repeated denials or broad address probing), quarantining the source and
emitting structured JSON logs for a SIEM. The Level 2 ACL still applies
underneath.

```mermaid
flowchart TD
    A["modbus_toolkit<br/><i>attacker</i>"] -- "probe-acl / fuzz<br/>trips detection" --> G["modbus_gateway_l3<br/><i>ACL + rate limit + recon quarantine</i>"]
    G -- "forwarded requests only" --> B["track_sim<br/><i>simulated PLC / HMI</i>"]
    G -- "JSON decisions + alerts" --> C[("structured log<br/>stdout / SIEM")]

    style A fill:#1f2430,stroke:#e06c75,color:#fff
    style G fill:#1f2430,stroke:#e5c07b,color:#fff
    style B fill:#1f2430,stroke:#61afef,color:#fff
    style C fill:#1f2430,stroke:#98c379,color:#fff
```

See [`docs/register-map.md`](docs/register-map.md) for the coil/register
layout, [`docs/gateway-rules.md`](docs/gateway-rules.md) for the Level 2
access-control policy, and
[`docs/level3-detection.md`](docs/level3-detection.md) for the Level 3
detection and rate-limiting behavior.

## Components

- **`simulator/track_sim.cpp`**: a Modbus TCP server simulating a
  track-management PLC: 4 tracks, each with active/inactive state, IFF
  friend/foe status, and bearing/range/altitude/speed. Logs every write it
  receives, tagged with the source IP, so it doubles as an attack log.
- **`gateway/modbus_gateway.cpp`**: the Level 2 access-control proxy.
  Parses each Modbus TCP request at the wire level and enforces a
  source-IP + function-code + address-range whitelist before forwarding
  to `track_sim`, returning real Modbus exception codes on denial. See
  `docs/gateway-rules.md` for the exact policy.
- **`gateway/modbus_gateway_l3.cpp`**: the Level 3 detection gateway. The
  same ACL as Level 2, plus per-IP write rate limiting, reconnaissance
  detection with automatic quarantine, and structured JSON logging. See
  `docs/level3-detection.md`.
- **`toolkit/modbus_toolkit.cpp`**: the attack CLI:
  - `enumerate`: dump all coils, holding registers, and input registers
  - `spoof-iff <track> <0|1>`: flip a track's IFF friend/foe status
  - `spoof-track <track> <bearing> <range_x10> <alt_x10> <speed>`: overwrite
    a track's kinematic data with attacker-chosen values
  - `kill-track <track>`: clear a track's active flag, erasing a real
    contact from the display
  - `ghost-track <track>`: fabricate a track with no underlying sensor data
  - `set-mode <0|1|2>`: change SYSTEM_MODE (standby/track/maintenance)
  - `lockout <0|1>` / `silence-alarm <0|1>`: force the console lockout or
    alarm-silence coils, denying control and alerting
  - `write-storm <count>`: flood the target with rapid register writes
  - `fuzz <iterations>`: send malformed/out-of-range function-code requests
    and report which ones the target accepted when it shouldn't have
  - `probe-acl`: map out a Level 2 gateway's write policy by testing a
    spread of addresses and classifying each response
  - `--bind-ip <ip>`: connect from a specific local source IP, to present
    as the trusted console against the Level 2 gateway

## Build

Requires `libmodbus-dev`, `pkg-config`, and CMake.

```bash
sudo apt-get install libmodbus-dev pkg-config cmake build-essential
mkdir build && cd build
cmake ..
make
```

## Run

**Level 1: direct, no defenses:**

```bash
./build/track_sim 127.0.0.1 15020
```

```bash
./build/modbus_toolkit 127.0.0.1 15020 enumerate
./build/modbus_toolkit 127.0.0.1 15020 spoof-iff 1 1
./build/modbus_toolkit 127.0.0.1 15020 kill-track 0
./build/modbus_toolkit 127.0.0.1 15020 ghost-track 3
./build/modbus_toolkit 127.0.0.1 15020 fuzz 200
```

**Level 2: through the access-control gateway:**

```bash
./build/track_sim 127.0.0.1 15020
./build/modbus_gateway 127.0.0.1 15021 127.0.0.1 15020
```

```bash
# Untrusted attacker - writes denied, reads still work
./build/modbus_toolkit 127.0.0.1 15021 probe-acl

# Trusted console - writes allowed within policy, still capped outside it
./build/modbus_toolkit --bind-ip 127.0.0.2 127.0.0.1 15021 probe-acl
```

Watch the gateway's terminal. It logs an ALLOW/DENY decision with the
reason for every request, so you can see the policy being enforced live.

**Level 3: detection and rate limiting:**

```bash
./build/track_sim 127.0.0.1 15020
./build/modbus_gateway_l3 127.0.0.1 15022 127.0.0.1 15020 | tee l3.log
```

```bash
# Recon that Level 2 merely denied now trips an alert and quarantines the source
./build/modbus_toolkit 127.0.0.1 15022 probe-acl

# Follow just the alerts from the structured JSON log
jq -c 'select(.event=="alert")' l3.log
```

## Sample output

`enumerate` against the simulator (Level 1), abridged:

```text
[*] Reading coils 0-31...
    coil[ 0] = 1
    coil[ 8] = 1
[*] Reading holding registers 0-127 ...
    hreg[  0] = 45
    hreg[  1] = 120
[*] No authentication was required to read this state.
```

The Level 3 gateway reacting to `probe-acl` reconnaissance (JSON, one object
per line, abridged):

```json
{"event":"decision","src":"127.0.0.1","fc":5,"addr":16,"qty":1,"action":"DENY","reason":"untrusted-ip"}
{"event":"alert","src":"127.0.0.1","type":"recon","detail":"6 denials / 6 distinct addrs in 10s window","action":"quarantine"}
{"event":"decision","src":"127.0.0.1","fc":3,"addr":0,"qty":1,"action":"DENY","reason":"quarantined"}
```

## Mapping to MITRE ATT&CK for ICS

Each toolkit mode illustrates a technique from the
[ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) matrix, and each
defensive level maps to a control that counters it. A few examples:

| Capability | Technique |
|------------|-----------|
| `spoof-iff`, `spoof-track` | Modify Parameter (T0836), Spoof Reporting Message (T0856) |
| `kill-track` | Manipulate I/O Image (T0835), Alarm Suppression (T0878) |
| `probe-acl`, `fuzz` | Remote System Discovery (T0846), Unauthorized Command Message (T0855) |

Full offensive and defensive table in
[`docs/mitre-attack.md`](docs/mitre-attack.md).

## What it doesn't cover

- The Level 2 and Level 3 gateways trust a source IP, which is spoofable. [`docs/gateway-rules.md`](docs/gateway-rules.md) explains where that stops working; the Level 4 gateway replaces IP trust with a pre-shared-key handshake.
- There is still no transport encryption: even the Level 4 handshake crosses an unencrypted channel. Real transport security (TLS or a VPN) is the remaining gap.
- The gateways handle one connection at a time, and the Level 4 gateway does not also run the Level 3 detection (composing auth + detection in one proxy is future work).
- The simulated PLC doesn't check values on purpose.
- In a real plant, the first fix is network segmentation. Modbus shouldn't be reachable from IT or the internet at all.

## OPC-UA comparison (optional)

An optional second target exposes the same track data over **OPC-UA**, a newer
OT protocol that has authentication in the protocol itself. Where the Modbus
simulator lets any client read and write with no credential, the OPC-UA server
requires a username/password session and rejects anonymous clients:

```bash
cmake -S . -B build -DBUILD_OPCUA=ON && cmake --build build   # see docs for open62541 setup
./build/opcua_track_sim
./build/opcua_toolkit anon   # refused - no credential
./build/opcua_toolkit auth   # operator/trackpass - connects and reads
```

OPC-UA is off by default, so the core Modbus build needs no extra dependency.
It builds against open62541 (installed, or fetched automatically). Build
details and the full contrast table are in [`docs/opcua.md`](docs/opcua.md).

## Detection rules

The other half of this lab is [ics-detection-lab](https://github.com/krnlbash/ics-detection-lab), where I'm writing Wazuh and Sigma rules to catch these attacks. The rules are still drafts.

## Telemetry and the plant

The Level 3 gateway emits ECS-shaped JSON telemetry; the schema is in
[`docs/telemetry.md`](docs/telemetry.md). `plant/run-plant.sh` brings up a
small multi-PLC segment instead of a single device, so detections run over a
more realistic environment. The detections that consume this live in
[ics-detection-lab](https://github.com/krnlbash/ics-detection-lab).

## DNP3 (second protocol)

A second ICS protocol, DNP3, has a minimal unauthenticated outstation and a
master/attacker under [`dnp3/`](dnp3/). The data-link framing and CRC are real
DNP3; the application layer is simplified for the lab. It shows the attack and
detection classes are not Modbus-specific. See [`docs/dnp3.md`](docs/dnp3.md).

## Level 4 authenticated gateway

`modbus_gateway_l4` requires a pre-shared-key challenge-response (HMAC-SHA256)
before proxying, so trust is cryptographic rather than IP-based. An attacker
without the key is rejected at the handshake whatever source IP they use. See
[`docs/level4-auth.md`](docs/level4-auth.md).

## Scope and ethics

- This toolkit is built and tested only against the bundled simulator.
- The "track-management" framing is illustrative - it is not a reproduction
  of any real radar, IFF, or air-defense system, protocol, or product.
  Real air-defense, radar, and avionics systems use specialized, typically
  classified or hardened protocols with no resemblance to Modbus; nothing
  here is transferable to that domain.
- Only run this against systems you own or are explicitly authorized to
  test. Unauthenticated Modbus TCP attacks against real ICS/SCADA
  infrastructure without authorization are illegal in most jurisdictions and
  can have physical-world safety consequences.
