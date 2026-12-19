"""JTAG/SWD OpenOCD handoff."""

from __future__ import annotations

from pathlib import Path

from garimoto.analysis.openocd import write_handoff, find_openocd
from garimoto.cli import main


def test_handoff_files_written(tmp_path: Path):
    handoff = write_handoff(tmp_path)
    assert Path(handoff["config"]).exists()
    assert Path(handoff["probe_script"]).exists()
    assert Path(handoff["runner"]).exists()


def test_runner_calls_openocd(tmp_path: Path):
    handoff = write_handoff(tmp_path)
    runner = Path(handoff["runner"]).read_text()
    assert "openocd" in runner
    probe = Path(handoff["probe_script"]).read_text()
    assert "halt" in probe
    assert "GARIMOTO_RESULT locked=" in probe


def test_openocd_absent_here():
    # OpenOCD is not installed in the test environment.
    assert find_openocd() is None


def test_cli_jtag_command(tmp_path: Path):
    code = main(["jtag", "--output", str(tmp_path / "jt")])
    assert code == 0
    assert (tmp_path / "jt" / "jtag" / "openocd.cfg").exists()
    assert (tmp_path / "jt" / "jtag" / "probe.sh").exists()
