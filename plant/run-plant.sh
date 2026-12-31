#!/usr/bin/env bash
# Start a small simulated plant: several track-management PLCs on one segment,
# with the Level 3 detection gateway in front of the first one. Logs are written
# under ./plant-logs/ (the gateway log is ECS JSON; see docs/telemetry.md).
#
# Usage: ./plant/run-plant.sh [path-to-build-dir]   (default: ./build)
set -euo pipefail
BUILD="${1:-./build}"
OUT="plant-logs"
mkdir -p "$OUT"

declare -a PIDS=()
cleanup() { echo; echo "[*] stopping plant"; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup INT TERM EXIT

# Three PLCs on the OT segment (distinct ports stand in for distinct devices).
for i in 0 1 2; do
    port=$((15020 + i*10))
    "$BUILD/track_sim" 127.0.0.1 "$port" > "$OUT/plc_${port}.log" 2>&1 &
    PIDS+=("$!")
    echo "[+] PLC $i on 127.0.0.1:$port -> $OUT/plc_${port}.log"
done
sleep 1

# Detection gateway in front of PLC 0, emitting ECS JSON for the SIEM.
"$BUILD/modbus_gateway_l3" 127.0.0.1 15022 127.0.0.1 15020 > "$OUT/gateway.jsonl" 2>&1 &
PIDS+=("$!")
echo "[+] L3 gateway on 127.0.0.1:15022 -> PLC 0, log $OUT/gateway.jsonl"
echo "[*] plant up. Attack 15022 (through the gateway) or a PLC port directly. Ctrl-C to stop."
wait
