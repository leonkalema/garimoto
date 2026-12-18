"""SocketCAN backend. Real CAN hardware.

This wraps python-can so GariMoto can talk to a physical bus through a USB-CAN
adapter, a PCAN device, or a vcan interface on Linux. It is an optional extra:
install with `pip install garimoto[hardware]`. The import is lazy so the core
tool and its tests run without python-can present.

Not exercised by the test suite. Validate it on your bench.
"""

from __future__ import annotations

from .base import CanBus, CanFrame, TransportError


class SocketCanBus(CanBus):
    """A CanBus backed by python-can on a SocketCAN channel."""

    def __init__(self, channel: str = "vcan0", *, fd: bool = False, bitrate: int | None = None) -> None:
        try:
            import can  # type: ignore
        except ImportError as exc:  # pragma: no cover - needs the extra
            raise TransportError(
                "python-can is not installed. Run: pip install garimoto[hardware]"
            ) from exc
        self._can = can
        kwargs: dict = {"interface": "socketcan", "channel": channel, "fd": fd}
        if bitrate is not None:
            kwargs["bitrate"] = bitrate
        self._bus = can.Bus(**kwargs)
        self._fd = fd

    def send(self, frame: CanFrame) -> None:  # pragma: no cover - needs hardware
        msg = self._can.Message(
            arbitration_id=frame.arb_id,
            data=frame.data,
            is_extended_id=frame.is_extended_id,
            is_fd=frame.is_fd or self._fd,
        )
        try:
            self._bus.send(msg, timeout=1.0)
        except Exception as exc:
            raise TransportError(f"socketcan send failed: {exc}") from exc

    def recv(self, timeout: float) -> CanFrame | None:  # pragma: no cover - needs hardware
        msg = self._bus.recv(timeout=timeout)
        if msg is None:
            return None
        return CanFrame(
            arb_id=msg.arbitration_id,
            data=bytes(msg.data),
            is_fd=bool(getattr(msg, "is_fd", False)),
            is_extended_id=bool(msg.is_extended_id),
            timestamp=float(getattr(msg, "timestamp", 0.0)),
        )

    def close(self) -> None:  # pragma: no cover - needs hardware
        try:
            self._bus.shutdown()
        except Exception:
            pass
