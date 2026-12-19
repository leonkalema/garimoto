"""Diagnostics manipulation: IO control (0x2F) and communication control (0x28)."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.agent.core import Agent


def _run(workers, profile=None, allow_writes=True):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.safety.allow_writes = allow_writes
    cfg.enabled_workers = workers
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


# ---- IO control ----

def test_open_actuator_flagged():
    result = _run(["io_control"])  # default profile: 0x4101 open
    titles = [f.title for f in result.exploration.findings]
    assert any("Actuator controllable via diagnostics without security" in t for t in titles)
    assert any("0x4101" in t for t in titles)


def test_secured_actuator_not_flagged():
    prof = default_profile()
    prof.io_dids = {0x4101: True}  # now requires security
    result = _run(["io_control"], profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert not any("0x4101" in t and "Actuator controllable" in t for t in titles)


def test_io_control_skipped_without_writes():
    result = _run(["io_control"], allow_writes=False)
    titles = [f.title for f in result.exploration.findings]
    assert not any("Actuator controllable" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("IO control test skipped" in f for f in facts)


# ---- communication control ----

def test_comm_disable_flagged_on_weak_profile():
    result = _run(["comm_control"])  # default: comm_control_requires_security False
    titles = [f.title for f in result.exploration.findings]
    assert any("communication can be disabled" in t.lower() for t in titles)


def test_comm_disable_refused_when_secured():
    prof = default_profile()
    prof.comm_control_requires_security = True
    result = _run(["comm_control"], profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert not any("communication can be disabled" in t.lower() for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("refused" in f.lower() for f in facts)


def test_comm_control_skipped_without_writes():
    result = _run(["comm_control"], allow_writes=False)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("Communication control test skipped" in f for f in facts)
