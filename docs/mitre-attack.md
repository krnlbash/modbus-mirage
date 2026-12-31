# MITRE ATT&CK for ICS Mapping

This maps each capability in modbus-mirage to a technique in the
[MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) matrix, and
maps the defensive levels to the controls that counter them. The mappings are
the author's assessment of which techniques each behavior illustrates against
an unauthenticated Modbus TCP target; they are meant as a learning aid, not a
formal detection-engineering artifact.

## Offensive capabilities (`modbus_toolkit`)

| Mode | Tactic | Technique (ID) | Why |
|------|--------|----------------|-----|
| `enumerate` | Collection / Discovery | Point & Tag Identification (T0861), Monitor Process State (T0801), Remote System Information Discovery (T0888) | Reads every coil, holding register, and input register with no auth, recovering the I/O image and live process state. |
| `probe-acl` | Discovery | Remote System Discovery (T0846), Network Connection Enumeration (T0840) | Classifies allow/deny responses to map the gateway's write policy and the attacker's own privilege boundary. |
| `spoof-track` | Impair Process Control | Modify Parameter (T0836), Manipulation of Control (T0831) | Overwrites a track's kinematic registers with attacker-chosen values. |
| `spoof-iff` | Impair Process Control / Evasion | Modify Parameter (T0836), Spoof Reporting Message (T0856) | Flips the friend/foe bit so the operator display shows a false classification. |
| `ghost-track` | Impair Process Control | Spoof Reporting Message (T0856), Unauthorized Command Message (T0855) | Fabricates a contact that no sensor reported. |
| `kill-track` | Inhibit Response Function | Manipulate I/O Image (T0835), Alarm Suppression (T0878) | Clears a real track's active flag, erasing it from the display. |
| `set-mode` | Impair Process Control | Change Operating Mode (T0858), Modify Parameter (T0836) | Writes SYSTEM_MODE to force standby/maintenance, disrupting operation. |
| `lockout` / `silence-alarm` | Inhibit Response Function | Alarm Suppression (T0878), Denial of View (T0815) | Forces the console-lockout / alarm-silence coils, denying control and alerting. |
| `write-storm` | Inhibit Response Function | Denial of Service (T0814) | Floods the target with rapid writes. |
| `fuzz` | Discovery / Impact prep | Unauthorized Command Message (T0855) | Sends malformed/out-of-range requests to find missing input validation that would enable the techniques above. |
| `--bind-ip` (trusted-console spoof) | Lateral Movement / Evasion | Valid Accounts (T0859), Spoof Reporting Message (T0856) | Presents a trusted source IP to defeat IP-based write authorization. |

Two techniques run through nearly all of the write modes:
**Unauthorized Command Message (T0855)** (commands the operator never issued)
and **Modify Parameter (T0836)** (changing values with no validation).

## Defensive mapping (the gateways)

| Level | Control | Counters |
|-------|---------|----------|
| Level 2 (`modbus_gateway`) | Source-IP + function-code + address-range allowlisting | Unauthorized writes from untrusted hosts (T0855, T0836); limits blast radius even for a trusted host. |
| Level 3 (`modbus_gateway_l3`) | Write rate limiting | Mass false-data injection / rapid parameter changes (T0836, T0831). |
| Level 3 (`modbus_gateway_l3`) | Reconnaissance detection + quarantine | Policy mapping and fuzzing (T0846, T0855); turns the recon that Level 2 allowed into an alert and a lockout. |
| Level 3 (`modbus_gateway_l3`) | Structured JSON logging | Supports detection/response workflows (correlation, SIEM ingestion). |

## What this does not claim

The "track-management" framing is illustrative. Real air-defense, radar, and
IFF systems do not run Modbus; see the Scope and ethics section of the README.
The value here is the attack/defense classes against unauthenticated Modbus
TCP, which transfer directly to the manufacturing, utility, and building-
automation deployments where Modbus actually runs.
