"""Full agent loop against the virtual ECU, plus the planner fallback."""

from __future__ import annotations

import pytest

from garimoto.config import Config
from garimoto.runner import run_against_sim
from garimoto.agent.planner import Planner, _parse_json_object
from garimoto.agent.llm import DeterministicLLM


def _bench_config(**safety):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    for k, v in safety.items():
        setattr(cfg.safety, k, v)
    return cfg


def test_run_refused_without_bench_confirmation():
    cfg = Config.example()  # bench_confirmed defaults False
    result = run_against_sim(cfg)
    assert not result.workers_run
    assert "bench" in result.stopped_reason


def test_full_run_finds_planted_weaknesses():
    cfg = _bench_config()
    result = run_against_sim(cfg)
    titles = [f.title for f in result.exploration.findings]
    # The weak security access algorithm must be found.
    assert any("Guessable security access" in t for t in titles)
    # The unauthenticated secret DID must be found.
    assert any("Sensitive data readable without authentication" in t for t in titles)
    # Evidence must verify.
    assert result.verified


def test_critical_finding_present_and_confirmed():
    cfg = _bench_config()
    result = run_against_sim(cfg)
    crit = [f for f in result.exploration.findings if f.severity == "critical"]
    assert crit
    # A critical finding carries evidence and is marked confirmed by the verifier.
    assert all(f.evidence_ids for f in crit)
    assert all(f.confirmed for f in crit)


def test_writable_did_found_when_writes_enabled():
    cfg = _bench_config(allow_writes=True)
    result = run_against_sim(cfg)
    titles = [f.title for f in result.exploration.findings]
    assert any("writable without security" in t.lower() for t in titles)


def test_writable_did_not_tested_when_writes_disabled():
    cfg = _bench_config(allow_writes=False)
    result = run_against_sim(cfg)
    titles = [f.title for f in result.exploration.findings]
    assert not any("writable without security" in t.lower() for t in titles)


def test_no_duplicate_did_findings():
    cfg = _bench_config()
    result = run_against_sim(cfg)
    secret = [f for f in result.exploration.findings
              if "Sensitive data readable" in f.title and "0xF1A0" in f.title]
    assert len(secret) == 1


def test_evidence_and_audit_verify_after_run():
    cfg = _bench_config()
    result = run_against_sim(cfg)
    assert result.evidence.verify()
    ok, bad = result.audit.verify()
    assert ok and bad == -1


def test_enabled_workers_filter():
    cfg = _bench_config()
    cfg.enabled_workers = ["service_discovery"]
    result = run_against_sim(cfg)
    assert result.workers_run == ["service_discovery"]


def test_planner_json_parsing():
    assert _parse_json_object('{"worker": "x", "args": {}}')["worker"] == "x"
    assert _parse_json_object('```json\n{"done": true}\n```')["done"] is True
    assert _parse_json_object('noise {"worker":"y"} trailing')["worker"] == "y"


def test_deterministic_planner_walks_pipeline():
    planner = Planner(DeterministicLLM())
    intent = planner.next_intent(
        goal="g", available=["service_discovery", "obd_probe"], ran=set(), state_summary=""
    )
    # obd_probe is earlier in the default pipeline.
    assert intent.worker == "obd_probe"
