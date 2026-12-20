# GariMoto — Feature List

Open-source autonomous automotive pentesting agent. An LLM planner drives real
CAN and UDS tooling against a target ECU, builds a findings graph with evidence,
and writes an ISO 21434-aligned report. Bench and lab use only, with written
authorization.

License: Apache-2.0. Language: Python. Status: planning.

---

## 1. Transport and hardware layer

The part that talks to the car. A web or network security tool never has this.

- SocketCAN support (Linux, any adapter that enumerates as a CAN interface)
- CAN and CAN-FD framing
- ISO-TP (ISO 15765-2) segmentation and reassembly
- DoIP (ISO 13400) over Ethernet for modern gateways
- K-line / KWP2000 (ISO 14230) for older ECUs
- Adapter backends: SocketCAN, PCAN, Vector, and a cheap USB-CAN fallback
- Bus speed and addressing config per target (11-bit and 29-bit IDs)
- Passive sniff mode (read only, no injection) for first contact

## 2. Protocol clients

The intelligence that knows what to send.

- UDS (ISO 14229) client covering the service set:
  - 0x10 session control, 0x11 ECU reset
  - 0x27 security access, seed request and key submit
  - 0x22 / 0x2E read and write data by identifier
  - 0x31 routine control
  - 0x34 to 0x37 request download, transfer data, transfer exit
  - 0x3E tester present keep-alive
  - 0x19 read DTC, 0x14 clear DTC
- OBD-II (SAE J1979) mode scan for basic recon
- XCP detection for calibration interfaces
- Response-code decoder with human-readable NRC meanings

## 3. Agent core

The brain: a planner-worker loop over a dual-graph model, built fresh under Apache-2.0.

- Planner-worker loop: planner splits a goal into intents, workers run them
- Asset graph: ECUs, services, data identifiers, routines, sessions discovered
- Exploration graph: what was tried, what it produced, what it proved
- Anchors linking findings to the exact bus frames that justify them
- Scope gate: only target IDs and interfaces the operator named
- Budget caps: token budget, turn budget, and request-rate limit per target
- Human approval gates for any write, reset, or flash action
- Turbo mode for read-only recon, never for writes

## 4. Attack and test workers

The automotive-specific modules the agent can call.

- UDS service discovery: probe which services an ECU answers
- Session escalation: find which sessions unlock which services
- Security access attack: seed/key probing, known-algorithm checks, brute
  budget for weak 0x27 (lab only, rate-limited)
- Data identifier enumeration: sweep 0x22 DIDs, flag sensitive reads
- Writable DID discovery: find 0x2E writes that should be locked
- Routine control enumeration: list callable 0x31 routines and gauge effect
- DTC harvesting and clearing test
- Memory read probing via 0x23 where exposed
- CAN fuzzing module: ISO-TP and raw frame fuzzing with crash detection
- Flash/transfer surface check: see if 0x34-0x37 is reachable without auth
- Firmware analysis handoff: pass an extracted image to Ghidra for static review

## 5. Knowledge base and intents

What makes it yours, not a generic scanner.

- Intent catalog mapped to UN R155 Annex 5 threat classes
- TARA-aware goals: damage scenarios and attack feasibility per finding
- Known weak-pattern library for 0x27 and common OEM mistakes
- CWE and attack-technique tagging on each finding
- Pluggable OEM profiles (DID maps, routine maps, session rules)

## 6. Safety interlocks

The guardrails that keep you from bricking a bench ECU.

- Bench-only default: refuses to run until the operator confirms isolation
- Dry-run mode: shows every frame it would send without sending it
- Write and flash actions blocked behind an explicit confirm each time
- Watchdog that stops on unexpected ECU reset or bus-off
- No live-vehicle mode in v1, on purpose
- Full frame log of everything sent and received

## 7. Evidence and audit

Evidence and audit, adapted to the bus.

- SHA-256 evidence anchoring on every finding
- Complete frame-level capture per intent, exportable as a CAN log
- Hash-chained audit log of agent decisions and operator approvals
- Independent verifier pass before a finding is marked confirmed
- Replay file so any finding can be reproduced frame for frame

## 8. LLM providers

- Anthropic, OpenAI, and any OpenAI-compatible endpoint
- Local Ollama for offline runs with no token cost
- Per-role model tiers (cheap model for recon, strong model for planning)
- Token spend tracking per run

## 9. Reporting

- ISO 21434-aligned finding report, HTML and PDF
- Severity by damage scenario and attack feasibility, not raw CVSS
- Per-finding evidence, affected ECU, service, and reproduction steps
- Machine-readable JSON export for your own pipelines
- Coverage view: which services and DIDs were tested, which were not

## 10. Interfaces and extensibility

- CLI first: garimoto scan, garimoto report
- Optional local web dashboard to watch the agent live
- Plugin API for new transports, workers, and OEM profiles
- MCP server mode so other agents can call GariMoto

---

## Build order

1. Transport layer plus UDS client, tested against a CAN simulator
2. Agent core with asset and exploration graphs
3. First worker: UDS service scan and 0x27 seed/key probe
4. Evidence capture and the verifier pass
5. Report generator
6. Knowledge base and OEM profiles
7. Web dashboard and MCP mode

## Honest limits

- Needs real hardware or a simulator to test. Cannot be verified from a laptop alone.
- First runs go against a bench ECU or simulator, never a live vehicle.
- Security access brute force is budget-limited and legal only on your own targets.
- Some OEM 0x27 algorithms are proprietary and will not yield without the key logic.

## Build status (v0.2.0)

Built and tested against the virtual ECU:
- Bus-wide ECU discovery (F1)
- Pluggable key-provider hook for OEM/Zero security access (F2)
- Memory-read worker 0x23 (F3)
- Transfer/flash surface worker 0x34 (F4)
- Bus-off / unexpected-reset watchdog (F5)
- External OEM profile from JSON (F6)
- Coverage matrix in the report (F7)
- Authentication service probe 0x29 (F8)
- DoIP vehicle discovery, encode/decode tested (F9)

Still pending, mostly because they need hardware or are large:
- K-line / KWP2000 transport
- XCP calibration interface
- Live DoIP discovery against a real gateway (functions built, bench-pending)
- SA2 GenerateKeyEx DLL loading (the key-provider hook covers the general case)
- Ghidra firmware handoff
- Interactive human-approval prompts for writes
- Web dashboard / live view
- PDF report
- MCP server mode

Each pending item is a known gap, not a silent one.
