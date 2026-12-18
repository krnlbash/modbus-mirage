# OPC-UA Comparison (optional component)

This is a deliberate contrast to the Modbus side of the project. It exposes
the same kind of track data over OPC-UA, a newer OT protocol that - unlike
Modbus TCP - has authentication built into the protocol.

The whole modbus-mirage story is "Modbus TCP has no auth, so anyone with a
network path can read and write." OPC-UA is what the industry reached for when
that stopped being acceptable. Showing both side by side makes the gap
concrete.

## Components

- **`opcua/opcua_track_sim.c`** - an OPC-UA server (open62541) exposing
  `Track1Bearing`, `Track1Active`, and `Track1IFFFriend`. It requires a
  username/password session and rejects anonymous clients.
- **`opcua/opcua_toolkit.c`** - a client with two modes: `anon` (connect with
  no credentials, expected to be rejected) and `auth` (connect as
  operator/trackpass and read the nodes).

Default demo credentials are `operator` / `trackpass`. They are not secret;
they exist to demonstrate the session/credential model Modbus lacks.

## Build

OPC-UA is off by default so the core Modbus build needs no extra dependency.
Enable it explicitly; open62541 is fetched and built automatically:

```bash
cmake -S . -B build -DBUILD_OPCUA=ON
cmake --build build
```

Requires `cmake`, `build-essential`, `git`, and `python3` (open62541's build
uses python3 to generate its nodeset).

## Run

```bash
./build/opcua_track_sim          # listens on opc.tcp://127.0.0.1:4840
```

```bash
# No credentials: refused (contrast this with Modbus enumerate, which is open)
./build/opcua_toolkit anon

# With credentials: connects and reads the track nodes
./build/opcua_toolkit auth
```

## The contrast in one line

| | Modbus TCP (`track_sim`) | OPC-UA (`opcua_track_sim`) |
|--|--|--|
| Session | none | yes |
| Identity / credential | none | username/password (here) |
| Anonymous read of live data | always works | rejected |
| Transport encryption | none | optional (not enabled in this demo) |

The remaining gap this demo does not close is transport encryption: these
credentials still cross an unencrypted channel. Enabling an OPC-UA security
policy (certificates + encryption) would be the natural next step, and mirrors
the "authenticated, encrypted tunnel" item on the Modbus side's roadmap.
