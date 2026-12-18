# Changelog

## 0.1.0
First working release. Planner-worker loop, ISO-TP, UDS client, virtual ECU,
eight workers, safety gate, evidence and audit, JSON/HTML reports. Full test
suite passing. Runs on Python 3.9+.

## 0.2.0
Feature build-out. Each item documented in docs/features/, built, and tested
against the virtual ECU before the next began.

- F1 Bus-wide ECU discovery. Multicast virtual bus; a discovery worker sweeps
  standard request ids and records every responder.
- F2 Pluggable key-provider hook. Supply your own seed-to-key algorithm (Zero)
  via config to get past OEM security access the weak checks cannot derive.
- F3 Memory-read worker (0x23). Flags memory readable without authentication.
- F4 Transfer/flash surface worker (0x34). Checks the flash entry point and its
  auth posture, gated behind safety.allow_flash.
- F5 Bus-off / unexpected-reset watchdog. Halts the run and raises a critical
  finding if the ECU stops answering mid-run.
- F6 External OEM profile from JSON. ECU profiles are data; `garimoto
  sim-profile` dumps an editable one.
- F7 Coverage matrix. The report shows what was tested, the outcome per item,
  and what was skipped.
- F8 Authentication service probe (0x29). Detects certificate-based access.
- F9 DoIP vehicle discovery. Message build/parse for ISO 13400 vehicle
  identification; live broadcast validated on a bench.

Workers grew from 8 to 13. Test suite grew to 74, all passing. Still Python 3.9+.
