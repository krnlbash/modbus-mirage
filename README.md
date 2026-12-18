# modbus-mirage

A Modbus TCP ICS attack toolkit, defensive gateways, and target simulator,
with an optional OPC-UA target that shows the same data over an authenticated protocol,
built around a simplified **track-management PLC** - the kind of controller
that could sit between a sensor feed and an operator display (HMI) in an
industrial control system. Written in C++ against
[libmodbus](https://libmodbus.org/), the library many real-world Modbus TCP
integrations (including industrial and research tooling) are built on.

This exists because unauthenticated Modbus TCP is still common in the field,
and the impact of that exposure is easier to reason about with a concrete,
runnable target than with slides. Everything here talks to a **bundled
simulator only** - there is no code in this repo that talks to real hardware
or a real network by default.

## Motivation

I built this to go beyond CTF writeups and produce a real, working tool: a
project that demonstrates understanding of a protocol and an attack class
end-to-end, not just a solved challenge. ICS security connects to a
longer-standing interest of mine in network-centric and
radar/air-defense-adjacent systems, which is why the simulated target is
framed as a track-management PLC rather than a generic factory device.

## Real-world relevance

Modbus TCP is a real, still-widely-deployed protocol - the mechanics
demonstrated here (unauthenticated enumeration, unauthorized writes,
fuzzing for missing bounds checks, access-control reconnaissance) transfer
directly to genuine Modbus deployments. The "track-management" framing is
illustrative rather than a reproduction of a real air-defense, radar, or
IFF system - see Scope and ethics below for what this project does and
does not represent.

**Where Modbus is actually deployed:**

- **Manufacturing plants generally** - cement, food processing, textiles,
  chemicals - anywhere PLCs control conveyor belts, mixers, kilns, or
  packaging lines. This is Modbus's original and still most common home,
  including within Pakistan's growing industrial automation sector.
- **Water/wastewater treatment** - pump stations, valve control
- **Building automation** - HVAC, access control, elevators in large
  facilities, including on military bases for general facility
  infrastructure - not weapons or radar systems
- **Drone manufacturing plants** - the factory floor building the drones
  (conveyor lines, assembly robots, quality-control stations) plausibly
  runs Modbus-based automation like any other manufacturing facility. A
  drone's own onboard flight systems are a separate, unrelated domain this
  project has nothing to do with.
- **Oil & gas, power distribution** - pipeline monitoring, some substation
  equipment

## Why this, and why this framing

Modbus TCP has no authentication or encryption in its base spec. That's not
a bug in a specific vendor's implementation - it's the protocol as designed
in 1979 and still deployed today. Given a network path to the PLC, any client
can read and write any exposed register or coil. This toolkit demonstrates
what that means concretely for a track-management-style target: an attacker
who can reach the PLC over the network can flip a hostile track to
"friendly," erase a real track from the operator's display, inject a track
that was never actually detected, or overwrite bearing/range/altitude/speed
data with no validation and no audit trail beyond what the target itself
happens to log.

## Architecture

**Level 1 - no defenses.** The toolkit talks directly to the simulated PLC.

```mermaid
flowchart TD
    A["modbus_toolkit<br/><i>attacker CLI</i>"] -- "Modbus TCP<br/>no auth · cleartext" --> B["track_sim<br/><i>simulated PLC / HMI</i>"]
    B -- "every write logged<br/>with source IP" --> C[("attack log<br/>stdout")]

    style A fill:#1f2430,stroke:#e06c75,color:#fff
    style B fill:#1f2430,stroke:#61afef,color:#fff
    style C fill:#1f2430,stroke:#98c379,color:#fff
```

**Level 2 - access-control gateway.** A proxy now sits in front of the PLC,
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

**Level 3 - detection and rate limiting.** The gateway now also watches how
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

- **`simulator/track_sim.cpp`** - a Modbus TCP server simulating a
  track-management PLC: 4 tracks, each with active/inactive state, IFF
  friend/foe status, and bearing/range/altitude/speed. Logs every write it
  receives, tagged with the source IP, so it doubles as an attack log.
- **`gateway/modbus_gateway.cpp`** - the Level 2 access-control proxy.
  Parses each Modbus TCP request at the wire level and enforces a
  source-IP + function-code + address-range whitelist before forwarding
  to `track_sim`, returning real Modbus exception codes on denial. See
  `docs/gateway-rules.md` for the exact policy.
- **`gateway/modbus_gateway_l3.cpp`** - the Level 3 detection gateway. The
  same ACL as Level 2, plus per-IP write rate limiting, reconnaissance
  detection with automatic quarantine, and structured JSON logging. See
  `docs/level3-detection.md`.
- **`toolkit/modbus_toolkit.cpp`** - the attack CLI:
  - `enumerate` - dump all coils, holding registers, and input registers
  - `spoof-iff <track> <0|1>` - flip a track's IFF friend/foe status
  - `spoof-track <track> <bearing> <range_x10> <alt_x10> <speed>` - overwrite
    a track's kinematic data with attacker-chosen values
  - `kill-track <track>` - clear a track's active flag, erasing a real
    contact from the display
  - `ghost-track <track>` - fabricate a track with no underlying sensor data
  - `fuzz <iterations>` - send malformed/out-of-range function-code requests
    and report which ones the target accepted when it shouldn't have
  - `probe-acl` - map out a Level 2 gateway's write policy by testing a
    spread of addresses and classifying each response
  - `--bind-ip <ip>` - connect from a specific local source IP, to present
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

**Level 1 - direct, no defenses:**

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

**Level 2 - through the access-control gateway:**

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

Watch the gateway's terminal - it logs an ALLOW/DENY decision with the
reason for every request, so you can see the policy being enforced live.

**Level 3 - detection and rate limiting:**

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

## Defensive notes

Levels 2 and 3 implement several real mitigations: an access-control gateway
(Level 2), and per-IP write rate limiting plus reconnaissance detection with
quarantine and structured logging (Level 3). The remaining standard Modbus/ICS
mitigations this exercise motivates are added one at a time:

- Network segmentation - ICS/OT networks should not be reachable from IT or
  the internet; Modbus TCP has no business being routable outside a
  purpose-built OT segment
- Authentication beyond IP-based trust (IP addresses are spoofable in ways
  a real token/credential isn't) - see `docs/gateway-rules.md` for how the
  current gateway's trust model works and where it stops
- Wrapping Modbus in an authenticated, encrypted tunnel (e.g. TLS or a VPN)
  since Modbus itself provides neither (the planned Level 4)
- Application-layer bounds checking on the PLC side - `track_sim`
  deliberately omits it (see the `fuzz` results) to mirror real deployments
  that also often omit it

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
