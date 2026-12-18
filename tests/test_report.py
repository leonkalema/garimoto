"""Report generation."""

from __future__ import annotations

import json
from pathlib import Path

from garimoto.config import Config
from garimoto.runner import run_against_sim
from garimoto.report import write_reports


def _run():
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    return run_against_sim(cfg)


def test_reports_written(tmp_path: Path):
    result = _run()
    paths = write_reports(result, tmp_path)
    for key in ("json", "html", "replay", "audit"):
        assert Path(paths[key]).exists()


def test_json_report_structure(tmp_path: Path):
    result = _run()
    paths = write_reports(result, tmp_path)
    data = json.loads(Path(paths["json"]).read_text())
    assert data["tool"] == "GariMoto"
    assert "findings" in data and data["findings"]
    # Findings sorted with critical first.
    assert data["findings"][0]["severity"] == "critical"
    # Every finding links an R155 class or a CWE.
    for f in data["findings"]:
        assert f["r155_class"] or f["cwe"]


def test_html_contains_findings(tmp_path: Path):
    result = _run()
    paths = write_reports(result, tmp_path)
    html = Path(paths["html"]).read_text()
    assert "GariMoto security report" in html
    assert "Guessable security access" in html


def test_replay_captures_frames(tmp_path: Path):
    # The recording link captures every payload, so replay has the traffic that
    # lets a finding be reproduced.
    result = _run()
    paths = write_reports(result, tmp_path)
    data = json.loads(Path(paths["replay"]).read_text())
    assert "frames" in data
    assert len(data["frames"]) > 0
    assert data["frames"][0]["dir"] in ("tx", "rx")
