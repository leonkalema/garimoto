"""Transport layer. Raw CAN, ISO-TP, and the DiagLink surface."""

from __future__ import annotations

from .base import CanBus, CanFrame, DiagLink, TransportError, TransportTimeout
from .isotp import IsoTpLink
from .virtual import VirtualBus, VirtualPort

__all__ = [
    "CanBus",
    "CanFrame",
    "DiagLink",
    "TransportError",
    "TransportTimeout",
    "IsoTpLink",
    "VirtualBus",
    "VirtualPort",
]


def build_diag_link(target, bus=None):
    """Build a DiagLink from a TargetConfig.

    For the virtual transport a VirtualBus port is used. For socketcan and doip
    the optional backends are imported lazily.
    """
    if target.transport == "virtual":
        if bus is None:
            raise ValueError("virtual transport needs a bus (use the sim harness)")
        return IsoTpLink(
            bus,
            tx_id=target.tx_id,
            rx_id=target.rx_id,
            is_extended_id=target.extended_addressing,
        )
    if target.transport == "socketcan":
        from .socketcan import SocketCanBus

        real_bus = SocketCanBus(channel=target.channel)
        return IsoTpLink(
            real_bus,
            tx_id=target.tx_id,
            rx_id=target.rx_id,
            is_extended_id=target.extended_addressing,
        )
    if target.transport == "doip":
        from .doip import DoIPLink

        return DoIPLink(host=target.doip_host, target_address=target.doip_logical_address)
    raise ValueError(f"unknown transport: {target.transport}")
