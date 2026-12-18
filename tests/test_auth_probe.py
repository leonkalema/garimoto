"""Authentication service probe (0x29)."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.agent.core import Agent


def _run(profile=None):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["auth_probe"]
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


def test_auth_present_flagged():
    prof = default_profile()
    prof.auth_service_present = True
    result = _run(profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert any("Authentication service present" in t for t in titles)
    assert result.coverage.to_dict()["matrix"]["auth_service"]["items"]["0x29"] == "present"


def test_auth_absent_by_default():
    result = _run()  # default profile has 0x29 off
    titles = [f.title for f in result.exploration.findings]
    assert not any("Authentication service present" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("0x29 not implemented" in f for f in facts)
