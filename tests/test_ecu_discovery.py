"""Bus-wide ECU discovery over a multicast bus."""

from __future__ import annotations

from garimoto.sim import MultiEcuHarness, SimHarness, default_profile
from garimoto.config import Config
from garimoto.agent.core import Agent


def _run_discovery(harness):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["ecu_discovery"]
    agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
    return agent.run()


def test_finds_two_ecus():
    harness = MultiEcuHarness([
        (0x7E0, 0x7E8, default_profile()),
        (0x7E1, 0x7E9, default_profile()),
    ])
    try:
        result = _run_discovery(harness)
        ecus = [a for a in result.assets.all("ecu") if a.key.startswith("ecu:0x7E")]
        keys = sorted(a.key for a in ecus)
        assert "ecu:0x7E0" in keys
        assert "ecu:0x7E1" in keys
        titles = [f.title for f in result.exploration.findings]
        assert any("ECUs reachable on the bus" in t for t in titles)
    finally:
        harness.close()


def test_single_ecu_found():
    harness = SimHarness()
    try:
        result = _run_discovery(harness)
        ecus = [a for a in result.assets.all("ecu") if a.key.startswith("ecu:0x7E")]
        assert len(ecus) == 1
        assert ecus[0].key == "ecu:0x7E0"
    finally:
        harness.close()


def test_discovery_skipped_without_bus():
    # No can_bus provided: the worker should note the skip, not crash.
    harness = SimHarness()
    try:
        cfg = Config.example()
        cfg.safety.bench_confirmed = True
        cfg.enabled_workers = ["ecu_discovery"]
        agent = Agent(cfg, harness.tester_link, can_bus=None)
        result = agent.run()
        facts = [n.text for n in result.exploration.nodes.values() if n.kind == "fact"]
        assert any("discovery skipped" in f.lower() for f in facts)
    finally:
        harness.close()
