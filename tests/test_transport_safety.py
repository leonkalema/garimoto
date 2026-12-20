"""Denied operations must never reach the wire.

The safety gate is enforced at the transport, not just recorded as a skipped
coverage note. When writes, flash and reset are off, or under dry-run, no state-
changing service id may appear in the frame log. This is checked against what was
actually sent, which is the only check that cannot be fooled by a worker that
records a skip but sends anyway.
"""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness
from garimoto.sim.profiles import default_profile
from garimoto.agent.core import Agent

STATE_CHANGING = {"11", "14", "28", "2e", "2f", "34", "35", "36", "37"}


def _wire_state_changing(**safety):
    cfg = Config.example()
    cfg.budget.probe_timeout_sec = 0.05
    cfg.safety.bench_confirmed = True
    for k, v in safety.items():
        setattr(cfg.safety, k, v)
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=default_profile())
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    return {e["payload"][:2] for e in res.frames.entries
            if e["dir"] == "tx" and e["payload"] and e["payload"][:2] in STATE_CHANGING}


def test_readonly_sends_no_state_changing_sid():
    assert _wire_state_changing() == set()


def test_dryrun_blocks_even_with_permissions():
    assert _wire_state_changing(allow_writes=True, allow_flash=True, allow_ecu_reset=True,
                                dry_run=True) == set()


def test_permissive_does_send_state_changing_sids():
    sent = _wire_state_changing(allow_writes=True, allow_flash=True, allow_ecu_reset=True)
    assert sent, "permissive run should exercise state-changing services"
