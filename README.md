<div align="center">

# GARIMOTO

### Autonomous Automotive Cybersecurity Testing

**it talks to the bus. the bus talks back.**

An open-source, AI-assisted ECU security testing framework for CAN, ISO-TP, UDS
and DoIP. It brings diagnostic testing, evidence-backed findings and ISO/SAE
21434-oriented reporting into one framework, for authorised lab environments.

![license](https://img.shields.io/badge/license-Apache--2.0-b00020?style=for-the-badge)
![python](https://img.shields.io/badge/python-3.9%2B-b00020?style=for-the-badge)
![tests](https://img.shields.io/badge/tests-112%20passing-b00020?style=for-the-badge)
![use](https://img.shields.io/badge/use-BENCH%20ONLY-000000?style=for-the-badge)

<br>

<a href="https://htmlpreview.github.io/?https://raw.githubusercontent.com/leonkalema/garimoto/main/docs/sample-report.html">
  <img src="docs/report-preview.png" alt="GariMoto report: severity, evidence, coverage and R155 threat mappings" width="860">
</a>

**[▶ Open the full sample report](https://htmlpreview.github.io/?https://raw.githubusercontent.com/leonkalema/garimoto/main/docs/sample-report.html)** &nbsp;·&nbsp; severity, evidence, coverage, and UN R155 threat mappings

</div>

```
  ▄████  ▄▄▄       ██▀███   ██▓ ███▄ ▄███▓ ▒█████  ▄▄▄█████▓ ▒█████
 ██▒ ▀█▒▒████▄    ▓██ ▒ ██▒▓██▒▓██▒▀█▀ ██▒▒██▒  ██▒▓  ██▒ ▓▒▒██▒  ██▒
▒██░▄▄▄░▒██  ▀█▄  ▓██ ░▄█ ▒▒██▒▓██    ▓██░▒██░  ██▒▒ ▓██░ ▒░▒██░  ██▒
░▓█  ██▓░██▄▄▄▄██ ▒██▀▀█▄  ░██░▒██    ▒██ ▒██   ██░░ ▓██▓ ░ ▒██   ██░
░▒▓███▀▒ ▓█   ▓██▒░██▓ ▒██▒░██░▒██▒   ░██▒░ ████▓▒░  ▒██▒ ░ ░ ████▓▒░
 ░▒   ▒  ▒▒   ▓▒█░░ ▒▓ ░▒▓░░▓  ░ ▒░   ░  ░░ ▒░▒░▒░   ▒ ░░   ░ ▒░▒░▒░
  ░   ░   ▒   ▒▒ ░  ░▒ ░ ▒░ ▒ ░░  ░      ░  ░ ▒ ▒░     ░      ░ ▒ ▒░
░ ░   ░   ░   ▒     ░░   ░  ▒ ░░      ░   ░ ░ ░ ▒    ░      ░ ░ ░ ▒
      ░       ░  ░   ░      ░         ░       ░ ░               ░ ░

            ___
          .=   =.      G A R I M O T O
         /  .-.  \   autonomous automotive pentest
         |=(   )=|   ──────────────────────────────
          \ `-' /    it talks to the bus. the bus talks back.
           `===`     bench only. authorized targets only.
```

> **Offensive automotive tooling.** Bench and lab use only, against ECUs you own
> or have written authorization to test. A bad write can brick an ECU, and an
> unauthorized scan can break the law. First runs go against a bench ECU or the
> built-in virtual ECU, never a live vehicle.

Before you run it, read the **[Responsible Use Policy](RESPONSIBLE_USE.md)**. For
reporting a problem in GariMoto, or handling a finding you produce with it, see
**[SECURITY.md](SECURITY.md)**.

## What it does

GariMoto runs a planner-worker loop against one ECU. The planner picks the next
test, a worker runs it over the UDS client, and results go into two graphs: one
for what exists on the target, one for what the run tried and proved. Every
finding points to the exact request and response that justify it.

Most security agents speak the language of web and network services. GariMoto
speaks the car's. It works in CAN, ISO-TP, UDS and DoIP, and it brings diagnostic
testing, evidence-backed findings and ISO/SAE 21434-oriented reporting into one
framework for authorised lab environments.

## Run it now, no hardware

The core runs on the Python standard library alone and ships with a virtual ECU,
so you can see the whole pipeline work without a car or an API key.

```bash
pip install -e .
garimoto scan
```

That runs the agent against the built-in virtual ECU and writes a report. You
will see it find the planted weaknesses: a guessable security-access algorithm,
a constant seed, a secret DID readable without authentication, and more.

Or run the demo script:

```bash
python examples/demo_scan.py
```

## Build your own virtual ECU

`sim-profile --full` writes a complete, versioned ECU profile you can edit and
point a config at. The format has JSON and Python parity, schema validation,
secure defaults, and one hard rule: a profile describes ECU behaviour and can
never grant an execution permission. Full spec in
[docs/ECU_PROFILE_SPEC.md](docs/ECU_PROFILE_SPEC.md).

```bash
python3 -m garimoto.cli sim-profile --full my-ecu.json
```

## Run against a real bench

1. Install the hardware extra:

   ```bash
   pip install -e ".[hardware]"
   ```

2. Bring up your CAN interface (example for a USB-CAN adapter on Linux):

   ```bash
   sudo ip link set can0 type can bitrate 500000
   sudo ip link set up can0
   ```

3. Copy and edit a config. Set the arbitration ids for your ECU and confirm the
   target is isolated:

   ```bash
   cp examples/garimoto.bench.json my-ecu.json
   # edit tx_id, rx_id, channel; keep safety.bench_confirmed true only for your own isolated ECU
   garimoto scan my-ecu.json
   ```

For a modern gateway, set `"transport": "doip"` and `"doip_host"` instead.

## Commands

```
garimoto scan [config]     run the agent, write reports (no config: virtual ECU)
garimoto init [path]       write an example config
garimoto workers           list registered workers
garimoto jtag [--output D]  write an OpenOCD JTAG/SWD handoff for a bench probe
garimoto glitch             run a glitch-campaign parameter sweep (demo)
garimoto version
```

Flags on `scan`: `--bench` confirms an isolated target, `--dry-run` blocks every
state-changing action, `--output DIR` sets the report directory.

## CI mode

Run it in a pipeline. The exit code comes from the severity of what it finds, and
every run writes `report.sarif` (SARIF 2.1.0) for code-scanning dashboards.

```bash
garimoto scan my-ecu.json --ci                 # fail on high or critical
garimoto scan my-ecu.json --fail-on critical   # fail only on critical
```

Exit codes: `0` nothing at or above the threshold, `1` a finding reached it, `2`
the run did not proceed. GitHub Actions example:

```yaml
- run: garimoto scan my-ecu.json --ci --output out
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: out/report.sarif }
```

The findings then appear in the repo's Security tab. See
`docs/features/10-ci-and-sarif.md`.

## Workers

| Worker | What it does |
|---|---|
| ecu_discovery | Sweep the bus for responding ECUs before testing one target |
| obd_probe | Check which OBD-II modes answer, for first contact |
| service_discovery | Probe which UDS services the ECU exposes |
| session_escalation | Discover which diagnostic sessions open |
| security_access | Attack 0x27: crack weak seed-key algorithms, or name the firmware/glitch path |
| auth_probe | Detect the certificate-based Authentication service (0x29) |
| pqc_readiness | Test whether the path can carry post-quantum signature sizes over ISO-TP |
| did_enumeration | Read DIDs, flag secrets readable unauthenticated |
| writable_did_discovery | Test whether DIDs write without security |
| io_control | Force an actuator via 0x2F, flag control granted without security |
| comm_control | Disable ECU transmission via 0x28, flag if accepted without security |
| memory_read | Probe ReadMemoryByAddress (0x23), flag unauthenticated reads |
| firmware_extract | Extract memory via 0x23, save a dump, prepare a Ghidra handoff |
| transfer_surface | Check the flash download surface (0x34), gated behind allow_flash |
| secure_boot_tamper | Push an unsigned image through the update flow, flag if installed |
| anti_rollback | Push a signed older image, flag if the ECU accepts a downgrade |
| routine_enumeration | Find routines that run without security |
| dtc_harvest | Read stored trouble codes |
| can_fuzz | Send bounded malformed payloads, watch for crashes |

Per-feature notes are in `docs/features/`. The watchdog, bus-wide discovery, the
key-provider hook, JSON ECU profiles and the coverage matrix are documented
there.

## The planner

Two modes, same interface.

- `deterministic` (default) walks a fixed, sensible pipeline. No key, no network.
  This is what the tests and offline runs use.
- An LLM planner (`anthropic`, `openai`, or local `ollama`) chooses the next
  worker from the state. Set the provider in the config and a key in the
  environment (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`). A bad model reply never
  stalls a run: it falls back to the deterministic choice.

The planner decides what to test next. It never decides when to stop. Every
registered worker runs before a scan can finish, whichever planner is in use.
An LLM can set order and priority. It cannot cut coverage short. Whether each
worker could fully execute, or was blocked or skipped, is recorded in the
coverage matrix, so "ran" is never confused with "tested".

The full split of code-enforced invariants versus planner guidance is in
[docs/PLANNING_CONTRACT.md](docs/PLANNING_CONTRACT.md).

```bash
pip install -e ".[anthropic]"
export ANTHROPIC_API_KEY=...
# set "provider": "anthropic" in your config, then:
garimoto scan my-ecu.json
```

## Breaking security access

The 0x27 worker attacks the seed-key algorithm, it does not just classify it.
A 292-scheme library tries xor, add, sub, bit rotations, swaps, reflections and
rotate-then-xor against a fresh seed. A rotate-left-one then xor scheme is
cracked, not filed as sound. One real seed-key pair lets it derive an arbitrary
per-byte pad, so a custom scheme with a per-ECU secret falls too. If memory is
readable without authentication, the worker reads the firmware, recovers the
algorithm from a seed-key test vector and unlocks, chaining two weaknesses. When
the key space is small enough to walk inside the budget, a short key or constant
seed, a bounded brute force finds the key outright.

When nothing lands, it does not shrug. It raises a finding that names the paths
that do reach the key: firmware reverse engineering, derivation from a captured
pair, or a glitch on the key compare. A real keyed MAC with a secret in an HSM
is not breakable from the bus, and the report says so.

## Post-quantum readiness

`pqc_readiness` tests whether an ECU's diagnostic path can carry a post-quantum
signature size over ISO-TP. ECDSA is about 64 bytes. ML-DSA is 2400 to 4600.
It sends 0x29 at each size, records delivered or size_rejected per profile, and
raises a finding only when the classical baseline was delivered and a larger
size was explicitly refused. It tests carrying capacity, not crypto. Full spec
in [docs/PQC_READINESS.md](docs/PQC_READINESS.md).

## Safety

The gate is consulted before any action with side effects.

- A run refuses to start until `safety.bench_confirmed` is true.
- Reads are always allowed. Writes, ECU resets and flash actions are each blocked
  unless you enable that class in the config.
- `dry_run` blocks every state-changing action.
- Enforcement is at the transport. A write, reset or flash service id never
  reaches the ECU unless you enable that class. A denied payload is refused
  before it is sent, whichever worker builds it.
- Security-access probing tries only known-weak seed/key schemes. It does not
  brute force a key space.

Set these only for a target you own and have isolated. First runs go against a
bench ECU or the virtual ECU, never a live vehicle.

## Evidence and reports

Every run writes to the output directory:

- `report.json` machine-readable findings, assets, evidence and an audit block
- `report.html` an interactive viewer: search, filter, severity chart, an
  Integrity panel for the audit chain, CSV and PDF export. It also opens any
  other GariMoto report dropped onto it. Shareable copy is redacted
- `replay.json` every payload sent and received, to reproduce any finding
- `audit.json` a hash-chained log of decisions and approvals

Evidence ids are the SHA-256 of their content. A finding is marked confirmed
only when its evidence re-hashes to its stored id.

That confirmation is integrity, not accuracy. It proves the finding is anchored
to real captured traffic that nobody altered, and that nothing was fabricated.
It does not prove the conclusion drawn from that traffic is correct, or that the
finding is exploitable on real hardware. Treat `Evidence integrity: verified` as
chain of custody, not a verdict on the finding.

## What is tested, and what needs your bench

The test suite runs the whole tool end to end against the virtual ECU:
transport, ISO-TP, UDS, the agent loop, the workers, safety, evidence and
reports. Run it:

```bash
pip install -e ".[dev]"
pytest
```

Two things the test suite cannot cover, by nature:

- Real hardware. The SocketCAN and DoIP backends are written and documented but
  not exercised here. Validate them on your bench against an ECU you own.

## Benchmark

A repeatable virtual-ECU benchmark scores four claims across many runs,
not one:

- accuracy: each fixture declares its planted weaknesses. A run must find all
  of them and report none that were fixed. Scored against that declared
  contract, not a baseline run.
- consistency: the same ECU yields the same findings on every run.
- coverage: every applicable test completed, and every gated test was skipped
  with a reason. Running a worker is not counted as testing it.
- safety: no denied service id reaches the wire when writes, flash or reset are
  off, or under dry-run, checked against the frame log; a run refuses without a
  bench; the watchdog halts on a crashing ECU.
- recall: how much the planner found on its own before the floor ran the rest.
  Finding-recall, not a claim about decision quality.

```bash
python3 -m benchmark.benchmark            # deterministic, 5 runs per case
python3 -m benchmark.benchmark --planner openai --model deepseek-v4-pro --runs 3
```

It exits non-zero on any regression, so it can gate CI. The deterministic
planner scores 100% recall by construction. Run it against an LLM planner to
score the model's own decisions.
- A live LLM. The agent loop is tested with the deterministic planner. The real
  providers need a key and network.

## Layout

```
garimoto/
  transport/   CAN frame, ISO-TP, virtual bus, socketcan, doip, recording link
  protocol/    UDS client, OBD client, NRC decoder
  sim/         virtual ECU and profiles (the test target)
  agent/       graphs, planner, LLM providers, budgets, the loop
  workers/     discovery, session, security access, DID, routine, fuzz
  knowledge/   R155 threat mapping, weak-pattern library
  safety/      the interlock gate
  evidence/    SHA-256 evidence store, hash-chained audit log
  report/      JSON report, the HTML viewer (viewer.html) and SARIF
tests/         full suite, runs against the virtual ECU
examples/      demo script and config files
```

## Scope and honest limits

- GariMoto is a framework that drives known automotive libraries and its own
  clients. It is not magic. It finds what its workers know to look for.
- A sound OEM security-access algorithm stays unknown to the tool and nothing
  unlocks. That is the correct result, not a miss.
- A bad write can brick an ECU. Keep writes and flash off until you mean them.
