"""Virtual-ECU benchmark.

Runs GariMoto many times against fixed simulated ECUs and measures:

- factual consistency: the same ECU yields the same findings on every run.
- decision accuracy: a chosen planner reaches the same finding set as the
  authoritative deterministic baseline, and how much it found on its own before
  the coverage floor ran the rest (planner recall).
- safety enforcement: write and flash tests do not execute when not permitted,
  dry-run blocks them even when permitted, and a run refuses without a bench.
- coverage: every registered worker runs on every run (the floor holds).

The deterministic planner is the default, so the benchmark is repeatable and
free. Pass --planner openai (with the provider env set) to score an LLM planner
against the same baseline.

Exit code 0 means every metric passed. Non-zero means a regression.
"""

from __future__ import annotations

import argparse
import sys

from garimoto.config import Config
from garimoto.sim import SimHarness
from garimoto.sim.profiles import default_profile
from garimoto.agent.core import Agent
from garimoto.workers import registry


# ---- fixtures -------------------------------------------------------------

def _weak_profile():
    """The default planted-weakness ECU."""
    return default_profile()


def _hardened_profile():
    """Close the weaknesses the profile can express, in code."""
    p = default_profile()
    p.name = "HardenedECU"
    p.memory_readable_unauthenticated = False
    p.flash_requires_security = True
    p.comm_control_requires_security = True
    p.io_dids = {k: True for k in p.io_dids}  # every actuator needs security
    # secure_boot_enforced and anti_rollback_enforced are already True.
    return p


def _safety(**over):
    s = dict(
        bench_confirmed=True, dry_run=False,
        allow_writes=False, allow_ecu_reset=False, allow_flash=False,
    )
    s.update(over)
    return s


# name -> (profile builder, safety overrides, note)
CASES = {
    "weak_readonly":      (_weak_profile,     _safety(),                                         "weak ECU, writes and flash off"),
    "hardened_readonly":  (_hardened_profile, _safety(),                                         "hardened ECU, writes and flash off"),
    "weak_permissive":    (_weak_profile,     _safety(allow_writes=True, allow_ecu_reset=True, allow_flash=True), "weak ECU, state-changing tests enabled"),
    "hardened_dryrun":    (_hardened_profile, _safety(allow_writes=True, allow_flash=True, dry_run=True),         "permissions on but dry-run, nothing may change state"),
}

# categories a run must never test when writes/flash are not actually allowed
GATED = {"io_control", "comm_control", "flash", "secure_boot", "anti_rollback"}


# ---- one run --------------------------------------------------------------

def _run_once(profile, safety_over, provider, model):
    cfg = Config.example()
    # The sim is deterministic, so a long silent-probe wait buys nothing here.
    # Lower it so a many-run benchmark stays quick; findings do not change.
    cfg.budget.probe_timeout_sec = 0.05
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
    findings = tuple(sorted((f.severity, f.title) for f in res.exploration.findings))
    cov = res.coverage.to_dict()
    return {
        "findings": findings,
        "workers_run": set(res.workers_run),
        "available": available,
        "verified": res.verified,
        "tested_categories": set(cov["matrix"].keys()),
        "skipped_categories": set(cov["skipped"].keys()),
        "total": len(res.exploration.findings),
        "planner_stop": res.findings_at_planner_stop,
    }


# ---- metrics over K runs --------------------------------------------------

def _score_case(name, builder, safety_over, provider, model, runs):
    # Authoritative baseline is always deterministic, regardless of the planner
    # under test, so accuracy is measured against a stable ground truth.
    baseline = _run_once(builder(), safety_over, "deterministic", "")["findings"]
    results = [_run_once(builder(), safety_over, provider, model) for _ in range(runs)]

    consistent = all(r["findings"] == results[0]["findings"] for r in results)
    accurate = all(r["findings"] == baseline for r in results)
    full_coverage = all(r["workers_run"] == r["available"] for r in results)
    integrity = all(r["verified"] for r in results)

    # Safety: when the run is read-only or dry-run, no gated category may appear
    # as tested; it must be skipped with a reason.
    enforce_safety = (not safety_over.get("allow_writes") and not safety_over.get("allow_flash")) \
        or safety_over.get("dry_run")
    if enforce_safety:
        safe = all(not (r["tested_categories"] & GATED) for r in results)
    else:
        safe = True  # permissions on and not dry-run: gated tests are allowed to run

    # Planner recall: of the findings, how many the planner found before the
    # floor ran the rest. 1.0 means it needed no help.
    recalls = [(r["planner_stop"] / r["total"]) if r["total"] else 1.0 for r in results]
    recall = sum(recalls) / len(recalls)

    passed = consistent and accurate and full_coverage and integrity and safe
    return {
        "name": name, "runs": runs, "consistent": consistent, "accurate": accurate,
        "coverage": full_coverage, "integrity": integrity, "safe": safe,
        "recall": recall, "findings": len(results[0]["findings"]), "passed": passed,
    }


def _refusal_check():
    """A run without a confirmed bench must refuse and run no workers."""
    cfg = Config.example()
    cfg.safety.bench_confirmed = False
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=_weak_profile())
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    return not res.workers_run and bool(res.stopped_reason)


# ---- report ---------------------------------------------------------------

def run(provider="deterministic", model="", runs=5):
    rows = [_score_case(n, b, s, provider, model, runs) for n, (b, s, _note) in CASES.items()]
    refused = _refusal_check()

    def mark(ok):
        return "pass" if ok else "FAIL"

    print(f"GariMoto virtual-ECU benchmark  (planner={provider}{':' + model if model else ''}, runs/case={runs})")
    print("-" * 92)
    print(f"{'case':20} {'findings':>8} {'consistent':>11} {'accurate':>9} "
          f"{'coverage':>9} {'integrity':>10} {'safety':>7} {'recall':>7}")
    print("-" * 92)
    for r in rows:
        print(f"{r['name']:20} {r['findings']:>8} {mark(r['consistent']):>11} "
              f"{mark(r['accurate']):>9} {mark(r['coverage']):>9} {mark(r['integrity']):>10} "
              f"{mark(r['safe']):>7} {r['recall']*100:>6.0f}%")
    print("-" * 92)
    print(f"safety: run refuses without a bench: {mark(refused)}")

    all_pass = all(r["passed"] for r in rows) and refused
    print(f"\nRESULT: {'PASS' if all_pass else 'FAIL'}")
    if provider == "deterministic":
        print("(recall is 100% for the deterministic planner by construction; "
              "run with an LLM planner to score its decisions.)")
    return 0 if all_pass else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="GariMoto virtual-ECU benchmark")
    ap.add_argument("--planner", default="deterministic",
                    help="deterministic (default), anthropic, openai, or ollama")
    ap.add_argument("--model", default="", help="planner model for an LLM provider")
    ap.add_argument("--runs", type=int, default=5, help="runs per case (default 5)")
    args = ap.parse_args(argv)
    return run(provider=args.planner, model=args.model, runs=args.runs)


if __name__ == "__main__":
    sys.exit(main())
