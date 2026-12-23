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

- F10 CI mode and SARIF. `--fail-on` severity gates the exit code, `--ci` is a
  shortcut, and every run writes report.sarif (SARIF 2.1.0) for code scanning.

- F11 Secure-boot tests. Two workers drive the UDS update flow: secure_boot_tamper
  pushes an unsigned image and flags it if installed, anti_rollback pushes a signed
  older image and flags an accepted downgrade. Both flash-gated. Sim models
  secure_boot_enforced and anti_rollback_enforced.

- F12 Firmware extraction and Ghidra handoff. firmware_extract pulls a memory
  region via 0x23, saves firmware.bin, flags unauthenticated extraction, and writes
  a runnable Ghidra analyzeHeadless command (TriCore default for Aurix TC3xx).

- F13 Diagnostics manipulation. io_control (0x2F) forces an actuator and flags
  control granted without security; comm_control (0x28) disables ECU transmission
  and flags it if accepted without security. Both write-gated, both restore state.
- F14 JTAG/SWD handoff. `garimoto jtag` writes an OpenOCD config, probe script and
  runner that report whether chip debug is locked. Off-bus; needs a probe.

- F15 Glitch-campaign scaffold. GariMoto arms and fires; a connected glitcher does
  the fault. GlitchCampaign sweeps parameters synced to a UDS step, ChipWhisperer
  backend (lazy) and a deterministic mock. `garimoto glitch` runs the demo sweep.

Workers grew from 8 to 18. Test suite grew to 112, all passing. Still Python 3.9+.

## 0.3.0
Planning contract and honest validation. Coverage and safety are enforced in
code, not left to the planner.

- Transport safety gate. A denied-class service id (write, ECU reset, flash)
  is blocked at the wire before it can reach the ECU, whoever sends it, and
  dry-run blocks them all. Enforcement moved off the honour system and into
  the transport. Locked by tests/test_transport_safety.py.
- Versioned ECU profile spec (docs/ECU_PROFILE_SPEC.md). JSON and Python have
  feature parity via `sim-profile --full`, with schema validation, explicit
  errors, unknown-field rejection, secure defaults, and lossless round-trip. A
  profile describes ECU behaviour only; it can never grant an execution
  permission. Locked by tests/test_profile_io.py.
- Security access now attacks the algorithm. A 292-scheme seed-key library
  (xor, add, sub, rotations, swaps, reflections, rotate-then-xor) cracks weak
  algorithms, so a rotate-left-one then xor scheme is broken, not filed as
  sound. Single-pair derivation recovers such a scheme from one seed and key.
  When nothing unlocks, the report names the firmware, derivation and glitch
  paths instead of shrugging. A real keyed MAC (hmac256) resists, as it should.
  Locked by tests/test_secaccess.py.
- Security-access lockout modelled in the virtual ECU (secaccess_max_attempts):
  after N bad keys a level locks and answers with requiredTimeDelayNotExpired
  until a reset. The worker's lockout handling now stops on it, tested end to
  end, so the attack does not hammer a real ECU into a brick.
- Bounded brute force. When the key space fits the configured budget, a short key
  or constant seed is walked outright. A space larger than the budget is not
  attempted, and the report says so rather than implying a partial search found
  anything. Locked by tests/test_secaccess.py.
- Firmware-driven key recovery. When memory is readable without authentication,
  security access reads the firmware, recovers the seed-key algorithm from a
  test vector and unlocks, chaining the two weaknesses. Derivation now recovers
  an arbitrary per-byte pad from one pair, beyond the fixed library, so a custom
  scheme with a per-ECU secret is broken. A keyed MAC still resists.
- Post-quantum readiness worker (pqc_readiness, 19th worker). Tests whether the
  0x29 diagnostic path can carry ML-DSA signature sizes over ISO-TP. A new
  TransportOverflow, distinct from a timeout, makes size_rejected real evidence,
  so a timeout is never read as a size limit. Per-profile table in JSON and HTML.
  Locked by tests/test_pqc_readiness.py and tests/test_transport_safety.py.
- Coverage floor. The planner sets order and priority but can never end a scan
  while a registered worker is unrun. Locked by tests/test_coverage_floor.py.
- Strict planner schema. Off-schema, wrong-typed or out-of-list LLM replies are
  rejected and the run falls back to the deterministic pipeline. Locked by
  tests/test_planner_schema.py.
- Planner reads each worker's description, removing name-based misreads such as
  treating the 0x29 Authentication probe as SecurityAccess key guessing.
- Live progress output per turn and worker, with the planner's reasoning.
- Coverage matrix in the terminal: tested versus not-tested, with reasons, so a
  worker that ran but could not test is not mistaken for a clean result.
- Evidence wording corrected to "integrity": it proves custody and tamper-
  evidence, not that a finding's conclusion is correct or exploitable.
- docs/PLANNING_CONTRACT.md: engine invariants versus planner guidance.
- Repeatable virtual-ECU benchmark (benchmark/) scoring factual consistency,
  decision accuracy, safety enforcement and coverage across many runs, with a
  pass/fail exit code. Locked by tests/test_benchmark.py.
- Interactive HTML report. report.html is now a single-file viewer: search,
  filter, sort, a severity chart, CSV and PDF export, and a drop zone that opens
  any other GariMoto report.json or report.html. It carries an Integrity panel
  showing the hash-chained audit: entry count, whether the chain is unbroken,
  the evidence re-hash, and one line that integrity is chain of custody, not
  proof of exploitability. The shareable HTML is redacted (evidence ids only,
  captured seed/key pairs masked); report.json keeps the full record for replay
  and gains an audit block. Locked by tests/test_report.py.

Validation is against the virtual ECU only. Hardware validation is pending.
