"""Firmware extraction worker and Ghidra handoff."""

from __future__ import annotations

from pathlib import Path

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.agent.core import Agent
from garimoto.analysis.ghidra import write_handoff, find_ghidra


def _run(tmp_path, profile=None, dump_size=256):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["firmware_extract"]
    cfg.output_dir = str(tmp_path)
    cfg.firmware.dump_size = dump_size
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


def test_extracts_dump_and_flags(tmp_path: Path):
    result = _run(tmp_path, dump_size=128)
    dump = tmp_path / "firmware.bin"
    assert dump.exists()
    assert dump.stat().st_size == 128
    titles = [f.title for f in result.exploration.findings]
    assert any("Firmware extractable without authentication" in t for t in titles)


def test_ghidra_handoff_files_created(tmp_path: Path):
    _run(tmp_path, dump_size=64)
    assert (tmp_path / "ghidra" / "analyze.sh").exists()
    assert (tmp_path / "ghidra" / "post_script.py").exists()
    script = (tmp_path / "ghidra" / "analyze.sh").read_text()
    assert "analyzeHeadless" in script
    assert "TriCore:LE:32:default" in script


def test_gated_profile_no_dump(tmp_path: Path):
    prof = default_profile()
    prof.memory_readable_unauthenticated = False
    result = _run(tmp_path, profile=prof)
    assert not (tmp_path / "firmware.bin").exists()
    titles = [f.title for f in result.exploration.findings]
    assert not any("Firmware extractable" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("not extractable" in f.lower() for f in facts)


def test_write_handoff_standalone(tmp_path: Path):
    dump = tmp_path / "fw.bin"
    dump.write_bytes(b"\x00" * 16)
    handoff = write_handoff(dump, tmp_path, processor="ARM:LE:32:v8")
    assert Path(handoff["script"]).exists()
    assert Path(handoff["post_script"]).exists()
    assert handoff["processor"] == "ARM:LE:32:v8"
    assert "ARM:LE:32:v8" in Path(handoff["script"]).read_text()


def test_find_ghidra_absent_here():
    # Ghidra is not installed in the test environment.
    assert find_ghidra() is None
