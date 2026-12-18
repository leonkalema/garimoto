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
    result = _run()
    levels = result.coverage.to_dict()["matrix"]["security_levels"]["items"]
    assert levels.get("0x01") == "weak"       # xor55
    assert levels.get("0x05") == "sound"      # oem2, no provider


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
    assert "Coverage" in html
    assert "security_levels" in html
