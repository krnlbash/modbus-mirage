# Simulated plant

`run-plant.sh` brings up a small OT segment instead of a single device: three
track-management PLCs (distinct ports standing in for distinct devices) with the
Level 3 detection gateway in front of the first one. It gives the detections a
more realistic, multi-source environment to run against, and the gateway log is
ECS JSON ready for a SIEM (see [`../docs/telemetry.md`](../docs/telemetry.md)).

```bash
cmake -S . -B build && cmake --build build
./plant/run-plant.sh
```

Logs land in `plant-logs/` (git-ignored). Point the toolkit at `15022` to go
through the gateway, or at a PLC port (`15020` / `15030` / `15040`) to hit a
device directly.
