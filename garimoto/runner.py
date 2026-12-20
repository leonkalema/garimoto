"""Wiring that builds a target link and runs the agent.

For the virtual transport this spins up the built-in sim ECU on a shared bus and
points the agent at it. For socketcan and doip it builds the real link. Keeping
this in one place means the CLI and the tests run the agent the same way.
"""

from __future__ import annotations

from .agent.core import Agent, RunResult
from .config import Config
from .sim import SimHarness


def run_against_sim(config: Config, progress=None) -> RunResult:
    """Run the agent against the built-in virtual ECU."""
    profile = None
    if config.target.profile_path:
        from .sim.profiles import profile_from_file

        profile = profile_from_file(config.target.profile_path)
    sim = SimHarness(tx_id=config.target.tx_id, rx_id=config.target.rx_id, profile=profile)
    try:
        agent = Agent(config, sim.tester_link, can_bus=sim.can_bus, progress=progress)
        return agent.run()
    finally:
        sim.close()


def run_against_hardware(config: Config, progress=None) -> RunResult:
    """Run the agent against a real bus (socketcan or doip)."""
    from .transport import build_diag_link
    from .transport.isotp import IsoTpLink

    link = build_diag_link(config.target)
    # If this is a CAN link, expose its bus so ECU discovery can sweep it.
    can_bus = link.bus if isinstance(link, IsoTpLink) else None
    try:
        agent = Agent(config, link, can_bus=can_bus, progress=progress)
        return agent.run()
    finally:
        link.close()


def run(config: Config, progress=None) -> RunResult:
    if config.target.transport == "virtual":
        return run_against_sim(config, progress=progress)
    return run_against_hardware(config, progress=progress)
