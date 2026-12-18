"""Transfer/flash surface worker (0x34)."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.agent.core import Agent


def _run(allow_flash, profile=None):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.safety.allow_flash = allow_flash
    cfg.enabled_workers = ["transfer_surface"]
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


def test_open_flash_surface_flagged_when_enabled():
    result = _run(allow_flash=True)  # default profile: flash_requires_security False
    titles = [f.title for f in result.exploration.findings]
    assert any("Flash download surface opens without security" in t for t in titles)
    crit = [f for f in result.exploration.findings if f.severity == "critical"]
    assert crit


def test_gated_flash_surface_not_flagged():
    prof = default_profile()
    prof.flash_requires_security = True
    result = _run(allow_flash=True, profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert not any("Flash download surface opens" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("gated behind security" in f for f in facts)


def test_skipped_when_flash_not_enabled():
    result = _run(allow_flash=False)
    titles = [f.title for f in result.exploration.findings]
    assert not any("Flash download surface" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("Flash surface check skipped" in f for f in facts)
