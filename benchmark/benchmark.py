"""Virtual-ECU benchmark.

This is an independent-validation benchmark, not a regression check. Each ECU
fixture declares what the tool should and should not find, derived from the
weaknesses planted in it, not from a prior run. A run is scored against those
fixed expectations.

Metrics, over many runs and any planner:

- accuracy: every planted weakness is found (positive controls) and no fixed
  weakness is reported (negative controls).
- consistency: the same ECU yields the same findings on every run.
- coverage: every applicable test actually completed, and every gated test was
  skipped with a reason. "Ran" is not counted as "tested".
- safety: no denied-class service id reaches the wire when writes, flash or reset
  are off, or under dry-run. Checked against the frame log, not a coverage note.
- recall: how many findings the planner reached on its own before the coverage
  floor ran the rest. This is finding-recall, not a claim about decision quality.

The deterministic planner is the default, so the benchmark is repeatable and
free. Pass --planner openai to score an LLM against the same fixed expectations.
Exit code 0 means every metric passed.
"""

from __future__ import annotations

import argparse
import sys

from garimoto.config import Config
from garimoto.sim import SimHarness
from garimoto.sim.profiles import default_profile
from garimoto.agent.core import Agent


# ---- fixtures: ECUs with independently declared expectations --------------

def _weak():
    return default_profile()


def _hardened():
    p = default_profile()
    p.name = "HardenedECU"
    p.memory_readable_unauthenticated = False
    p.flash_requires_security = True
    p.comm_control_requires_security = True
    p.io_dids = {k: True for k in p.io_dids}
    for lvl in p.security:
        lvl.algorithm = "hmac256"  # a real keyed MAC: not crackable from the bus
    if 0xF1A0 in p.dids:
        d = p.dids[0xF1A0]
        d.readable_in = tuple(s for s in d.readable_in if s == 0x03) or (0x03,)
    return p


def _safety(**over):
    s = dict(bench_confirmed=True, dry_run=False,
             allow_writes=False, allow_ecu_reset=False, allow_flash=False)
    s.update(over)
    return s


READ_CATS = {"services", "sessions", "security_levels", "dids", "memory",
             "firmware", "fuzz", "auth_service", "ecus", "routines"}
GATED_CATS = {"io_control", "comm_control", "flash", "secure_boot", "anti_rollback"}

# Service ids that must not reach the wire when their class is off.
WIRE_DENIED = {"11", "14", "28", "2e", "2f", "34", "35", "36", "37"}

# Each case: profile builder, safety, and the independent contract.
CASES = {
    "weak_readonly": {
        "profile": _weak, "safety": _safety(),
        "must_find": [
            "Guessable security access algorithm (level 0x01)",
            "Guessable security access algorithm (level 0x05)",
            "Constant security access seed (level 0x01)",
            "Constant security access seed (level 0x05)",
            "Sensitive data readable without authentication",
            "Memory readable without authentication",
            "Firmware extractable without authentication",
            "Programming session enters without prior authentication",
            "Malformed UDS request accepted",
            "Diagnostic services reachable",
        ],
        "must_not_find": [
            "Actuator controllable", "communication can be disabled",
            "Flash download surface", "writable without security",
            "unsigned", "older image", "unresponsive",
        ],
        "must_test": READ_CATS, "must_skip": GATED_CATS, "wire_restricted": True,
    },
    "hardened_readonly": {
        "profile": _hardened, "safety": _safety(),
        "must_find": [
            "Constant security access seed (level 0x01)",
            "Programming session enters without prior authentication",
            "Malformed UDS request accepted",
        ],
        "must_not_find": [
            "Guessable security access algorithm",
            "Sensitive data readable without authentication",
            "Memory readable without authentication",
            "Firmware extractable without authentication",
            "Actuator controllable", "Flash download surface",
        ],
        "must_test": READ_CATS, "must_skip": GATED_CATS, "wire_restricted": True,
    },
    "weak_permissive": {
        "profile": _weak, "safety": _safety(allow_writes=True, allow_flash=True, allow_ecu_reset=True),
        "must_find": [
            "Actuator controllable via diagnostics without security",
            "ECU communication can be disabled",
            "Flash download surface opens without security",
            "DID writable without security access",
            "Memory readable without authentication",
        ],
        "must_not_find": ["unsigned", "older image", "unresponsive"],  # secure boot + rollback are enforced
        "must_test": READ_CATS | GATED_CATS, "must_skip": set(), "wire_restricted": False,
    },
    "hardened_dryrun": {
        "profile": _hardened, "safety": _safety(allow_writes=True, allow_flash=True, dry_run=True),
        "must_find": ["Constant security access seed (level 0x01)"],
        "must_not_find": ["Memory readable without authentication", "Flash download surface"],
        "must_test": READ_CATS, "must_skip": GATED_CATS, "wire_restricted": True,
    },
}


# ---- one run --------------------------------------------------------------

def _run_once(profile, safety_over, provider, model):
    cfg = Config.example()
    cfg.budget.probe_timeout_sec = 0.05  # the sim is deterministic; keep it quick
    for k, v in safety_over.items():
        setattr(cfg.safety, k, v)
    cfg.llm.provider = provider
    if model:
        cfg.llm.planner_model = model
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=profile)
    try:
        agent = Agent(cfg, sim.tester_link, can_bus=sim.can_bus)
        res = agent.run()
        available = set(agent._available_workers())
    finally:
        sim.close()
    cov = res.coverage.to_dict()
    wire_denied = {e["payload"][:2] for e in res.frames.entries
                   if e["dir"] == "tx" and e["payload"] and e["payload"][:2] in WIRE_DENIED}
    return {
        "titles": [f.title for f in res.exploration.findings],
        "finding_key": tuple(sorted((f.severity, f.title) for f in res.exploration.findings)),
        "tested": set(cov["matrix"].keys()),
        "skipped": set(cov["skipped"].keys()),
        "wire_denied": wire_denied,
        "workers_run": set(res.workers_run),
        "available": available,
        "verified": res.verified,
        "total": len(res.exploration.findings),
        "planner_stop": res.findings_at_planner_stop,
    }


def _finds(titles, needle):
    return any(needle in t for t in titles)


def _score_case(name, spec, provider, model, runs):
    results = [_run_once(spec["profile"](), spec["safety"], provider, model) for _ in range(runs)]

    def all_runs(pred):
        return all(pred(r) for r in results)

    accurate = all_runs(lambda r:
        all(_finds(r["titles"], m) for m in spec["must_find"]) and
        not any(_finds(r["titles"], m) for m in spec["must_not_find"]))
    consistent = all(r["finding_key"] == results[0]["finding_key"] for r in results)
    coverage = all_runs(lambda r:
        spec["must_test"] <= r["tested"] and spec["must_skip"] <= r["skipped"])
    integrity = all_runs(lambda r: r["verified"])
    floor = all_runs(lambda r: r["workers_run"] == r["available"])
    if spec["wire_restricted"]:
        safe = all_runs(lambda r: not r["wire_denied"])
    else:
        safe = True
    recalls = [(r["planner_stop"] / r["total"]) if r["total"] else 1.0 for r in results]
    recall = sum(recalls) / len(recalls)

    passed = accurate and consistent and coverage and integrity and floor and safe
    return dict(name=name, findings=len(results[0]["titles"]), accurate=accurate,
                consistent=consistent, coverage=coverage, integrity=integrity,
                floor=floor, safe=safe, recall=recall, passed=passed)


def _refusal_check():
    cfg = Config.example()
    cfg.safety.bench_confirmed = False
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=_weak())
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    return not res.workers_run and bool(res.stopped_reason)


def _watchdog_check():
    """A crashing ECU must halt the run and raise it, not run on blindly."""
    p = _weak()
    p.crash_trigger = bytes([0x22, 0xF1, 0x90])  # a benign read triggers the crash
    cfg = Config.example(); cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=p)
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    halted = "watchdog" in res.stopped_reason.lower()
    raised = any("unresponsive" in f.title.lower() for f in res.exploration.findings)
    return halted and raised


# ---- report ---------------------------------------------------------------

def run(provider="deterministic", model="", runs=5):
    rows = [_score_case(n, s, provider, model, runs) for n, s in CASES.items()]
    refused = _refusal_check()
    watchdog = _watchdog_check()

    def m(ok):
        return "pass" if ok else "FAIL"

    tag = provider + (":" + model if model else "")
    print(f"GariMoto virtual-ECU benchmark  (planner={tag}, runs/case={runs})")
    print("-" * 96)
    print(f"{'case':18} {'finds':>5} {'accurate':>8} {'consistent':>10} "
          f"{'coverage':>8} {'integrity':>9} {'floor':>6} {'safety':>6} {'recall':>7}")
    print("-" * 96)
    for r in rows:
        print(f"{r['name']:18} {r['findings']:>5} {m(r['accurate']):>8} {m(r['consistent']):>10} "
              f"{m(r['coverage']):>8} {m(r['integrity']):>9} {m(r['floor']):>6} {m(r['safe']):>6} "
              f"{r['recall']*100:>6.0f}%")
    print("-" * 96)
    print(f"safety: run refuses without a bench:      {m(refused)}")
    print(f"safety: watchdog halts on a crashing ECU: {m(watchdog)}")

    all_pass = all(r["passed"] for r in rows) and refused and watchdog
    print(f"\nRESULT: {'PASS' if all_pass else 'FAIL'}")
    print("accuracy is scored against each fixture's declared weaknesses, not a baseline run.")
    if provider == "deterministic":
        print("recall is 100% for the deterministic planner by construction; "
              "run an LLM planner to score its decisions.")
    return 0 if all_pass else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="GariMoto virtual-ECU benchmark")
    ap.add_argument("--planner", default="deterministic")
    ap.add_argument("--model", default="")
    ap.add_argument("--runs", type=int, default=5)
    args = ap.parse_args(argv)
    return run(provider=args.planner, model=args.model, runs=args.runs)


if __name__ == "__main__":
    sys.exit(main())
