"""OBD-II client (SAE J1979).

A light client for basic recon: which modes answer, and which PIDs mode 01
supports. Runs over the same DiagLink as UDS. Useful as a first contact probe
before the UDS work starts.
"""

from __future__ import annotations

from ..transport.base import DiagLink, TransportTimeout

MODE_CURRENT_DATA = 0x01
MODE_FREEZE_FRAME = 0x02
MODE_STORED_DTC = 0x03
MODE_VEHICLE_INFO = 0x09

OBD_RESPONSE_OFFSET = 0x40


class ObdClient:
    def __init__(self, link: DiagLink, timeout: float = 2.0) -> None:
        self.link = link
        self.timeout = timeout

    def query(self, mode: int, pid: int | None = None) -> bytes | None:
        payload = bytes([mode]) if pid is None else bytes([mode, pid])
        try:
            resp = self.link.request(payload, timeout=self.timeout)
        except TransportTimeout:
            return None
        if not resp or resp[0] != mode + OBD_RESPONSE_OFFSET:
            return None
        return bytes(resp[1:])

    def supported_pids(self, base: int = 0x00) -> list[int]:
        """Decode the 4-byte supported-PID bitmask returned by mode 01 PID 0x00."""
        data = self.query(MODE_CURRENT_DATA, base)
        if not data or len(data) < 5:
            return []
        mask = int.from_bytes(data[1:5], "big")
        pids = []
        for i in range(32):
            if mask & (1 << (31 - i)):
                pids.append(base + 1 + i)
        return pids

    def scan_modes(self, modes=(0x01, 0x03, 0x09)) -> list[int]:
        """Return the modes that answered at all."""
        answered = []
        for m in modes:
            if self.query(m, 0x00 if m in (0x01, 0x09) else None) is not None:
                answered.append(m)
        return answered
