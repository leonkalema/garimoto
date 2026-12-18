"""Bus-off / unexpected-reset watchdog."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.agent.core import Agent


def test_watchdog_halts_on_crash():
    prof = default_profile()
    prof.crash_trigger = bytes([0x23])  # ECU dies on the memory-read probe
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["memory_read"]
    harness = SimHarness(profile=prof)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        result = agent.run()
    finally:
        harness.close()
    assert "watchdog" in result.stopped_reason
    titles = [f.title for f in result.exploration.findings]
    assert any("ECU became unresponsive" in t for t in titles)
    crit = [f for f in result.exploration.findings if f.severity == "critical"]
    assert crit


def test_healthy_run_does_not_trip_watchdog():
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["memory_read"]
    harness = SimHarness()  # no crash trigger
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        result = agent.run()
    finally:
        harness.close()
    assert "watchdog" not in result.stopped_reason
    titles = [f.title for f in result.exploration.findings]
    assert not any("ECU became unresponsive" in t for t in titles)


def test_watchdog_can_be_disabled():
    prof = default_profile()
    prof.crash_trigger = bytes([0x23])
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.safety.stop_on_unexpected_reset = False
    cfg.enabled_workers = ["memory_read"]
    harness = SimHarness(profile=prof)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        result = agent.run()
    finally:
        harness.close()
    assert "watchdog" not in result.stopped_reason
