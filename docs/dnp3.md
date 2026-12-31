# DNP3 (second protocol)

A second ICS protocol alongside Modbus, to show the same attack/detect loop is
not Modbus-specific. DNP3 is common in electric and water utilities and, in its
base form, has the same core weakness as Modbus TCP: no authentication. A master
that can reach the outstation can read every point or issue control commands.

## What is implemented

- **`dnp3/dnp3_wire.h`** - real DNP3 data-link framing (0x0564 start, length,
  control, dest/src, CRC-16/DNP on the header and each data block). The CRC is
  verified against the standard check value (0xEA82) by `dnp3_crc_test`, which
  runs in CI.
- **`dnp3/dnp3_outstation.cpp`** - a minimal DNP3 TCP outstation (port 20000)
  holding a handful of points, with no authentication. It logs every request as
  ECS JSON (dataset `dnp3.outstation`), so the detection pipeline consumes it the
  same way it consumes the Modbus gateway log.
- **`dnp3/dnp3_toolkit.cpp`** - a minimal master / attacker: `read` (integrity
  poll / enumeration), `operate` and `write` (unauthenticated control), and
  `fuzz`.

The data-link layer is genuine DNP3. The **application layer is simplified** for
the lab (a compact transport / app-control / function-code / payload layout
shared by the outstation and master); it is not a full DNP3 object model. That
keeps the component dependency-free and CI-buildable while still demonstrating
the attack and detection classes.

## Build and run

```bash
cmake -S . -B build && cmake --build build
./build/dnp3_outstation 127.0.0.1 20000 | tee dnp3.jsonl
```

```bash
./build/dnp3_toolkit 127.0.0.1 20000 read            # enumeration
./build/dnp3_toolkit 127.0.0.1 20000 operate 0 1234  # unauthenticated control
./build/dnp3_toolkit 127.0.0.1 20000 fuzz 50
```

Detections for these attacks live in
[ics-detection-lab](https://github.com/krnlbash/ics-detection-lab).
