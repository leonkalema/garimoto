"""CLI CI mode: exit codes from the severity threshold."""

from __future__ import annotations

from pathlib import Path

from garimoto.cli import main


def test_default_scan_exits_zero(tmp_path: Path):
    code = main(["scan", "--output", str(tmp_path)])
    assert code == 0


def test_fail_on_high_exits_one(tmp_path: Path):
    # The sim run has a critical finding, so --fail-on high must fail.
    code = main(["scan", "--output", str(tmp_path), "--fail-on", "high"])
    assert code == 1


def test_fail_on_info_exits_one(tmp_path: Path):
    code = main(["scan", "--output", str(tmp_path), "--fail-on", "info"])
    assert code == 1


def test_ci_flag_defaults_fail_on_high(tmp_path: Path):
    code = main(["scan", "--output", str(tmp_path), "--ci"])
    assert code == 1


def test_fail_on_none_passes(tmp_path: Path):
    code = main(["scan", "--output", str(tmp_path), "--fail-on", "none"])
    assert code == 0


def test_sarif_file_emitted_by_scan(tmp_path: Path):
    main(["scan", "--output", str(tmp_path)])
    assert (Path(tmp_path) / "report.sarif").exists()
