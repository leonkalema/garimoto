"""SARIF output and CI severity gating."""

from __future__ import annotations

import json
from pathlib import Path

from garimoto.config import Config
from garimoto.runner import run_against_sim
from garimoto.report import write_reports, to_sarif, meets_threshold, highest_severity_rank
from garimoto.report.sarif import _fingerprint, SEVERITY_TO_LEVEL


def _run():
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    return run_against_sim(cfg)


def test_sarif_shape():
    sarif = to_sarif(_run())
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "GariMoto"
    assert run["tool"]["driver"]["rules"], "rules must be present"
    assert run["results"], "results must be present"


def test_sarif_levels_and_locations():
    sarif = to_sarif(_run())
    for res in sarif["runs"][0]["results"]:
        assert res["level"] in ("error", "warning", "note")
        assert res["ruleId"]
        assert res["locations"], "every result needs a location"
        assert res["locations"][0]["logicalLocations"][0]["name"]
        assert "garimotoFindingV1" in res["partialFingerprints"]


def test_critical_maps_to_error():
    sarif = to_sarif(_run())
    crit = [r for r in sarif["runs"][0]["results"]
            if r["properties"]["severity"] == "critical"]
    assert crit
    assert all(r["level"] == "error" for r in crit)
    assert SEVERITY_TO_LEVEL["critical"] == "error"
    assert SEVERITY_TO_LEVEL["medium"] == "warning"
    assert SEVERITY_TO_LEVEL["info"] == "note"


def test_fingerprint_is_stable_across_runs():
    # The same finding on two runs must share a fingerprint (not the random id).
    r1 = _run()
    r2 = _run()
    f1 = next(f for f in r1.exploration.findings if f.severity == "critical")
    f2 = next(f for f in r2.exploration.findings if f.severity == "critical")
    assert f1.id != f2.id  # per-run ids differ
    assert _fingerprint(f1) == _fingerprint(f2)  # fingerprints match


def test_sarif_written_to_disk(tmp_path: Path):
    paths = write_reports(_run(), tmp_path)
    assert "sarif" in paths
    data = json.loads(Path(paths["sarif"]).read_text())
    assert data["version"] == "2.1.0"


def test_threshold_gating():
    result = _run()
    assert highest_severity_rank(result) == 5  # critical present
    assert meets_threshold(result, "critical")
    assert meets_threshold(result, "high")
    assert meets_threshold(result, "info")
    assert not meets_threshold(result, "none")
