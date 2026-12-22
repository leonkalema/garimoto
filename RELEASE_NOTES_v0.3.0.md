# GariMoto 0.3.0

Coverage and safety are enforced in code, not entrusted to the planner. This
release also adds a repeatable benchmark so the claims can be checked, not taken
on faith.

## What changed
- **Transport safety gate.** A denied-class service id (write, ECU reset, flash)
  is blocked at the wire before it can reach the ECU, whoever sends it. Dry-run
  blocks them all. Safety enforcement is in the transport, not on the honour
  system.
- **Coverage floor.** The planner chooses order and priority. It can never end a
  scan while a registered worker is unrun. A planner that stops early has the
  rest of the workers run for it.
- **Strict planner schema.** An LLM reply that is off-schema, wrong-typed, or
  names a worker outside the allowed list is rejected. The run falls back to the
  deterministic pipeline and never runs an invented worker.
- **Honest coverage.** The report and terminal separate what was tested from what
  was skipped and why. A worker that ran but could not test is not shown as a
  clean result.
- **Honest evidence wording.** "Evidence integrity: verified" means custody and
  tamper-evidence, not that a finding's conclusion is correct or exploitable.
- **Versioned ECU profile spec.** Build any virtual ECU from JSON with
  `sim-profile --full`: JSON/Python parity, schema validation, explicit errors,
  secure defaults, lossless round-trip. A profile describes behaviour only and
  can never grant an execution permission. See docs/ECU_PROFILE_SPEC.md.
- **Post-quantum readiness.** A 19th worker tests whether the 0x29 diagnostic
  path can carry ML-DSA signature sizes over ISO-TP, with a real overflow signal
  so a timeout is never read as a size limit. Carrying capacity only, not crypto.
  See docs/PQC_READINESS.md.
- **Planning contract.** docs/PLANNING_CONTRACT.md sets out which rules are
  engine invariants and which are best-effort planner guidance.

## Validation
A repeatable virtual-ECU benchmark scores four claims across many runs:

```
case               accurate consistent coverage integrity floor safety
weak_readonly          pass       pass     pass      pass  pass   pass
hardened_readonly      pass       pass     pass      pass  pass   pass
weak_permissive        pass       pass     pass      pass  pass   pass
hardened_dryrun        pass       pass     pass      pass  pass   pass
run refuses without a bench:                                 pass
watchdog halts on a crashing ECU:                            pass
RESULT: PASS
```

Accuracy is scored against each fixture's declared weaknesses, positive and
negative controls, not agreement with a baseline run. Safety is checked against
the frame log: no denied service id reaches the wire.

Run it:

```bash
python3 -m benchmark.benchmark
```

## Scope, stated plainly
Validation is against the bundled virtual ECU only. The SocketCAN and DoIP
backends are written and documented but not yet exercised on hardware. Hardware
validation is pending. Integrity checks prove chain of custody, not real-world
exploitability.
