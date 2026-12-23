"""Coverage matrix."""

from __future__ import annotations

import json
from pathlib import Path

from garimoto.config import Config
from garimoto.runner import run_against_sim
from garimoto.report import write_reports


def _run(**safety):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    for k, v in safety.items():
        setattr(cfg.safety, k, v)
    return run_against_sim(cfg)


def test_coverage_records_categories():
    result = _run()
    cov = result.coverage.to_dict()["matrix"]
    for category in ("ecus", "services", "sessions", "security_levels", "dids"):
        assert category in cov
        assert cov[category]["tested"] > 0


def test_coverage_marks_weak_and_sound_levels():
    # xor55 and oem2 are both weak: the attack library cracks them.
    result = _run()
    levels = result.coverage.to_dict()["matrix"]["security_levels"]["items"]
    assert levels.get("0x01") == "weak"       # xor55
    assert levels.get("0x05") == "weak"       # oem2 (rotate-then-xor), now cracked


def test_coverage_marks_a_real_keyed_mac_sound():
    # A real keyed MAC resists the library, so it is correctly marked sound.
    from garimoto.sim import SimHarness
    from garimoto.sim.profiles import default_profile
    from garimoto.agent.core import Agent
    p = default_profile()
    for lvl in p.security:
        lvl.algorithm = "hmac256"
    cfg = Config.example(); cfg.safety.bench_confirmed = True; cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=p)
    try:
        result = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    levels = result.coverage.to_dict()["matrix"]["security_levels"]["items"]
    assert levels.get("0x01") == "sound"


def test_flash_skip_recorded_when_disabled():
    result = _run(allow_flash=False)
    skipped = result.coverage.to_dict()["skipped"]
    assert "flash" in skipped


def test_report_has_coverage(tmp_path: Path):
    result = _run()
    paths = write_reports(result, tmp_path)
    data = json.loads(Path(paths["json"]).read_text())
    assert "coverage" in data
    assert "matrix" in data["coverage"]
    html = Path(paths["html"]).read_text()
    assert "Test coverage" in html
    assert "security_levels" in html
