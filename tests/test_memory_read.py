"""Memory-read worker (0x23)."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.sim.ecu import VirtualEcu
from garimoto.agent.core import Agent
from garimoto.protocol import UdsClient


def _run(profile=None):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.enabled_workers = ["memory_read"]
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


def test_unauthenticated_memory_read_flagged():
    result = _run()  # default profile has the planted weakness
    titles = [f.title for f in result.exploration.findings]
    assert any("Memory readable without authentication" in t for t in titles)


def test_gated_memory_read_not_flagged():
    prof = default_profile()
    prof.memory_readable_unauthenticated = False
    result = _run(profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert not any("Memory readable without authentication" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("gated" in f.lower() for f in facts)


def test_sim_0x23_direct():
    with SimHarness() as sim:
        uds = UdsClient(sim.tester_link, timeout=1.0)
        data = uds.read_memory_by_address(0x10, 8)
        assert len(data) == 8
