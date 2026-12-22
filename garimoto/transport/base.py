"""Transport abstractions.

A CanBus moves raw CAN frames. An IsoTpLink moves whole UDS payloads over a
CanBus using ISO-TP segmentation. A DiagLink is the thing a protocol client
talks to: send a request payload, get a response payload. Everything above the
transport layer depends only on DiagLink, so a virtual bus and a real CAN bus
are interchangeable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class CanFrame:
    """One CAN or CAN-FD frame."""

    arb_id: int
    data: bytes
    is_fd: bool = False
    is_extended_id: bool = False
    timestamp: float = 0.0

    def __post_init__(self) -> None:
        maxlen = 64 if self.is_fd else 8
        if len(self.data) > maxlen:
            raise ValueError(f"frame data too long ({len(self.data)} > {maxlen})")
        if not (0 <= self.arb_id <= 0x1FFFFFFF):
            raise ValueError(f"arbitration id out of range: {hex(self.arb_id)}")

    def hex(self) -> str:
        return self.data.hex()


class TransportError(Exception):
    """Transport could not complete the operation."""


class TransportTimeout(TransportError):
    """No frame or response arrived in time."""


class TransportBlocked(TransportError):
    """The safety gate refused to put this payload on the wire."""


class TransportOverflow(TransportError):
    """The receiver refused the message size with a flow-control overflow.
    Distinct from a timeout: this is positive evidence of a size limit."""


class CanBus(Protocol):
    """A raw CAN bus. Implementations: VirtualBus, SocketCanBus."""

    def send(self, frame: CanFrame) -> None: ...

    def recv(self, timeout: float) -> CanFrame | None: ...

    def close(self) -> None: ...


class DiagLink(Protocol):
    """A diagnostic link that carries whole request/response payloads.

    This is the only transport surface the UDS and OBD clients see.
    """

    def request(self, payload: bytes, timeout: float = 2.0) -> bytes:
        """Send a request payload and return the response payload."""
        ...

    def send_only(self, payload: bytes) -> None:
        """Send a payload with no response expected (for example tester present)."""
        ...

    def close(self) -> None: ...


def now() -> float:
    return time.monotonic()
