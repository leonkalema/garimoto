"""In-process virtual CAN bus.

Two endpoints share one bus. Frames written by one are readable by the other.
No kernel module, no hardware, no privileges. This is what lets GariMoto run and
be tested anywhere. The virtual ECU in garimoto.sim attaches to the far end.
"""

from __future__ import annotations

import queue
import threading

from .base import CanBus, CanFrame, now


class VirtualBus(CanBus):
    """A bus with two named ports. Each port reads frames the other wrote.

    Frames also carry their arbitration id, so a single bus with two ports is
    enough to model a tester and one ECU. A hub (many ECUs) can be built on top
    by filtering on arb_id, but one ECU covers the common bench case.
    """

    def __init__(self) -> None:
        self._q_to_a: "queue.Queue[CanFrame]" = queue.Queue()
        self._q_to_b: "queue.Queue[CanFrame]" = queue.Queue()
        self._closed = False
        self._lock = threading.Lock()
        # Every frame that crossed the bus, for the evidence log.
        self.history: list[CanFrame] = []

    def _record(self, frame: CanFrame) -> None:
        with self._lock:
            self.history.append(frame)

    def port(self, name: str) -> "VirtualPort":
        if name not in ("a", "b"):
            raise ValueError("port name must be 'a' or 'b'")
        return VirtualPort(self, name)

    # Port A writes to B's inbox and reads from A's inbox.
    def _send_from(self, name: str, frame: CanFrame) -> None:
        if self._closed:
            raise RuntimeError("bus is closed")
        stamped = CanFrame(
            arb_id=frame.arb_id,
            data=frame.data,
            is_fd=frame.is_fd,
            is_extended_id=frame.is_extended_id,
            timestamp=now(),
        )
        self._record(stamped)
        if name == "a":
            self._q_to_b.put(stamped)
        else:
            self._q_to_a.put(stamped)

    def _recv_for(self, name: str, timeout: float) -> CanFrame | None:
        q = self._q_to_a if name == "a" else self._q_to_b
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        self._closed = True


class VirtualPort(CanBus):
    """One end of a VirtualBus, presented as a CanBus."""

    def __init__(self, bus: VirtualBus, name: str) -> None:
        self._bus = bus
        self._name = name

    def send(self, frame: CanFrame) -> None:
        self._bus._send_from(self._name, frame)

    def recv(self, timeout: float) -> CanFrame | None:
        return self._bus._recv_for(self._name, timeout)

    def close(self) -> None:
        # Closing a port does not close the shared bus.
        pass


class MulticastBus:
    """A broadcast CAN fabric with any number of ports.

    A frame sent by one port is delivered to every other port, exactly like a
    real CAN bus where all nodes hear every frame and filter by arbitration id.
    This lets one tester and several ECUs share one bus, which is what bus-wide
    ECU discovery needs.
    """

    def __init__(self) -> None:
        self._ports: list["MulticastPort"] = []
        self._lock = threading.Lock()
        self._closed = False
        self.history: list[CanFrame] = []

    def new_port(self) -> "MulticastPort":
        port = MulticastPort(self)
        with self._lock:
            self._ports.append(port)
        return port

    def _deliver(self, sender: "MulticastPort", frame: CanFrame) -> None:
        if self._closed:
            raise RuntimeError("bus is closed")
        stamped = CanFrame(
            arb_id=frame.arb_id,
            data=frame.data,
            is_fd=frame.is_fd,
            is_extended_id=frame.is_extended_id,
            timestamp=now(),
        )
        with self._lock:
            self.history.append(stamped)
            targets = [p for p in self._ports if p is not sender]
        for p in targets:
            p._inbox.put(stamped)

    def close(self) -> None:
        self._closed = True


class MulticastPort(CanBus):
    """One node on a MulticastBus."""

    def __init__(self, bus: MulticastBus) -> None:
        self._bus = bus
        self._inbox: "queue.Queue[CanFrame]" = queue.Queue()

    def send(self, frame: CanFrame) -> None:
        self._bus._deliver(self, frame)

    def recv(self, timeout: float) -> CanFrame | None:
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        pass
