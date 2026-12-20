"""The coverage floor must hold: no planner may end a scan with workers unrun.

If this test fails, something removed or weakened the floor in
garimoto/agent/core.py, and an LLM planner could silently cut a scan short,
under-testing the ECU. Treat a failure here as a correctness regression, not a
flaky test.
"""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness
from garimoto.sim.profiles import default_profile
from garimoto.agent.core import Agent


class _EarlyStopPlanner:
    """Mimics an LLM planner that quits after two workers."""

    def __init__(self, real) -> None:
        self._real = real
        self._n = 0

    def next_intent(self, **kwargs):
        self._n += 1
        if self._n <= 2:
            return self._real.next_intent(**kwargs)
        return None  # claim the run is done while workers remain


def _run_with_early_stop():
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    sim = SimHarness(
        tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=default_profile()
    )
    try:
        agent = Agent(cfg, sim.tester_link, can_bus=sim.can_bus)
        agent.planner = _EarlyStopPlanner(agent.planner)
        result = agent.run()
        return agent, result
    finally:
        sim.close()


def test_floor_runs_every_worker_after_early_stop():
    agent, result = _run_with_early_stop()
    available = set(agent._available_workers())
    missing = sorted(available - set(result.workers_run))
    assert not missing, f"coverage floor broken: workers left unrun: {missing}"


def test_floor_recovers_findings_and_verifies():
    _, result = _run_with_early_stop()
    assert result.verified
    # can_fuzz runs late; its finding is the one an early stop would miss.
    assert any("Malformed" in f.title for f in result.exploration.findings)
