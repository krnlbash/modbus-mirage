# Telemetry schema (ECS)

The Level 3 gateway (`modbus_gateway_l3`) emits one JSON object per line on
stdout in [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
shape, so it ingests into a SIEM the way production OT telemetry would. This is
the contract the [ics-detection-lab](https://github.com/krnlbash/ics-detection-lab)
rules code against.

## Decision event (one per request)

```json
{"@timestamp":"2026-12-31T01:00:00","event":{"module":"modbus_mirage","dataset":"modbus_mirage.gateway","kind":"event","category":["network"],"type":["access"],"action":"modbus-write","outcome":"failure"},"source":{"ip":"127.0.0.1"},"modbus":{"function_code":5,"address":16,"quantity":1,"decision":"DENY","reason":"out-of-range"}}
```

| Field | Meaning |
|-------|---------|
| `@timestamp` | ISO-8601 local time |
| `event.module` / `event.dataset` | `modbus_mirage` / `modbus_mirage.gateway` |
| `event.kind` | `event` for decisions, `alert` for gateway alerts |
| `event.category` | `["network"]` (decisions), `["intrusion_detection"]` (alerts) |
| `event.action` | `modbus-read`, `modbus-write`, `modbus-other`, `gateway-info` |
| `event.outcome` | `success` (allowed) or `failure` (denied) |
| `source.ip` | client source IP |
| `modbus.function_code` | Modbus function code |
| `modbus.address` / `modbus.quantity` | target address and item count |
| `modbus.decision` | `ALLOW` / `DENY` |
| `modbus.reason` | `policy-ok`, `untrusted-ip`, `out-of-range`, `unknown-function`, `rate-limited`, `quarantined`, `short-frame` |

## Alert event (gateway raised its own alarm)

```json
{"@timestamp":"...","event":{"module":"modbus_mirage","dataset":"modbus_mirage.gateway","kind":"alert","category":["intrusion_detection"],"action":"quarantine","outcome":"unknown"},"source":{"ip":"127.0.0.1"},"modbus":{"alert_type":"recon"},"message":"6 denials / 6 distinct addrs in 10s window"}
```

Wazuh decodes nested JSON into dotted fields (`data.event.action`,
`data.source.ip`, `data.modbus.reason`, ...), and Sigma rules address them as
`event.action`, `source.ip`, `modbus.reason`, and so on.
