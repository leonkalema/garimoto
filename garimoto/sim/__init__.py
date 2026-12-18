"""Virtual ECU and harnesses that wire a tester to one or more ECUs on a bus."""

from __future__ import annotations

from ..transport.virtual import VirtualBus, MulticastBus
from ..transport.isotp import IsoTpLink
from .ecu import VirtualEcu, spawn_default_ecu
from .profiles import EcuProfile, default_profile, Did, Routine, SecurityLevel


class SimHarness:
    """A bench in a box: a virtual bus, a running ECU, and a tester DiagLink.

    Built on a multicast fabric so the tester port can also be swept for bus-wide
    ECU discovery. tx/rx are from the tester's point of view. self.can_bus is the
    tester's raw CAN port, for workers that probe at the CAN layer.
    """

    def __init__(
        self,
        tx_id: int = 0x7E0,
        rx_id: int = 0x7E8,
        profile: EcuProfile | None = None,
    ) -> None:
        self.bus = MulticastBus()
        self.can_bus = self.bus.new_port()
        self.tester_link = IsoTpLink(self.can_bus, tx_id=tx_id, rx_id=rx_id)
        self.ecu = VirtualEcu(
            self.bus.new_port(), tx_id=rx_id, rx_id=tx_id, profile=profile
        )
        self.ecu.start()

    def close(self) -> None:
        self.ecu.stop()
        self.bus.close()

    def __enter__(self) -> "SimHarness":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class MultiEcuHarness:
    """A tester plus several ECUs on one multicast bus, for discovery tests.

    Pass a list of (tx_id, rx_id, profile) from the tester's point of view. The
    first entry is the primary target the agent talks to. self.can_bus is the
    tester port used to sweep the bus.
    """

    def __init__(self, ecus: list[tuple[int, int, EcuProfile | None]]) -> None:
        if not ecus:
            raise ValueError("need at least one ECU")
        self.bus = MulticastBus()
        self.can_bus = self.bus.new_port()
        primary_tx, primary_rx, _ = ecus[0]
        self.tester_link = IsoTpLink(self.can_bus, tx_id=primary_tx, rx_id=primary_rx)
        self.ecus: list[VirtualEcu] = []
        for tx_id, rx_id, profile in ecus:
            # From the ECU's point of view tx/rx are mirrored.
            ecu = VirtualEcu(self.bus.new_port(), tx_id=rx_id, rx_id=tx_id, profile=profile)
            ecu.start()
            self.ecus.append(ecu)

    def close(self) -> None:
        for ecu in self.ecus:
            ecu.stop()
        self.bus.close()

    def __enter__(self) -> "MultiEcuHarness":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


__all__ = [
    "VirtualBus",
    "MulticastBus",
    "VirtualEcu",
    "spawn_default_ecu",
    "SimHarness",
    "MultiEcuHarness",
    "EcuProfile",
    "default_profile",
    "Did",
    "Routine",
    "SecurityLevel",
]
