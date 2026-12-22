"""UDS client (ISO 14229).

Builds UDS requests, sends them over a DiagLink, parses responses, and raises a
clear error on a negative response. Covers the service set a bench pentest needs.
Response-pending (NRC 0x78) is handled by waiting for the real response.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..transport.base import DiagLink, TransportTimeout, TransportBlocked, TransportOverflow
from .nrc import nrc_name

# Service IDs
SID_DIAGNOSTIC_SESSION_CONTROL = 0x10
SID_ECU_RESET = 0x11
SID_CLEAR_DTC = 0x14
SID_READ_DTC = 0x19
SID_READ_DATA_BY_ID = 0x22
SID_READ_MEMORY_BY_ADDRESS = 0x23
SID_SECURITY_ACCESS = 0x27
SID_COMMUNICATION_CONTROL = 0x28
SID_AUTHENTICATION = 0x29
SID_WRITE_DATA_BY_ID = 0x2E
SID_IO_CONTROL = 0x2F
SID_ROUTINE_CONTROL = 0x31
SID_REQUEST_DOWNLOAD = 0x34
SID_REQUEST_UPLOAD = 0x35
SID_TRANSFER_DATA = 0x36
SID_REQUEST_TRANSFER_EXIT = 0x37
SID_TESTER_PRESENT = 0x3E

POSITIVE_RESPONSE_OFFSET = 0x40
NEGATIVE_RESPONSE = 0x7F
NRC_RESPONSE_PENDING = 0x78

# Session types
SESSION_DEFAULT = 0x01
SESSION_PROGRAMMING = 0x02
SESSION_EXTENDED = 0x03
SESSION_SAFETY = 0x04

# Routine control sub-functions
ROUTINE_START = 0x01
ROUTINE_STOP = 0x02
ROUTINE_RESULTS = 0x03

SESSION_NAMES = {
    0x01: "default",
    0x02: "programming",
    0x03: "extendedDiagnostic",
    0x04: "safetySystemDiagnostic",
}


class NegativeResponse(Exception):
    """The ECU returned a negative response."""

    def __init__(self, service: int, nrc: int) -> None:
        self.service = service
        self.nrc = nrc
        super().__init__(
            f"service 0x{service:02X} negative response: {nrc_name(nrc)} (0x{nrc:02X})"
        )


class UnexpectedResponse(Exception):
    """The ECU response did not match the request."""


@dataclass
class UdsResponse:
    service: int
    data: bytes  # everything after the response service id

    @property
    def raw(self) -> bytes:
        return bytes([self.service + POSITIVE_RESPONSE_OFFSET]) + self.data


class UdsClient:
    def __init__(
        self,
        link: DiagLink,
        *,
        timeout: float = 2.0,
        probe_timeout: float | None = None,
        pending_retries: int = 5,
    ) -> None:
        self.link = link
        self.timeout = timeout
        # Presence probes use a shorter timeout, because for a probe a missing
        # response is a normal result, not a failure to wait out.
        self.probe_timeout = probe_timeout if probe_timeout is not None else min(timeout, 0.5)
        self.pending_retries = pending_retries

    # ---------- core request ----------

    def _request(self, payload: bytes, timeout: float | None = None) -> UdsResponse:
        service = payload[0]
        t = self.timeout if timeout is None else timeout
        resp = self.link.request(payload, timeout=t)
        retries = self.pending_retries
        while True:
            if not resp:
                raise UnexpectedResponse("empty response")
            if resp[0] == NEGATIVE_RESPONSE:
                echoed = resp[1] if len(resp) > 1 else 0
                nrc = resp[2] if len(resp) > 2 else 0
                if nrc == NRC_RESPONSE_PENDING and retries > 0:
                    retries -= 1
                    resp = self.link.recv_payload(timeout=self.timeout) \
                        if hasattr(self.link, "recv_payload") else resp
                    continue
                raise NegativeResponse(echoed or service, nrc)
            if resp[0] != service + POSITIVE_RESPONSE_OFFSET:
                raise UnexpectedResponse(
                    f"response sid 0x{resp[0]:02X} does not match request 0x{service:02X}"
                )
            return UdsResponse(service=service, data=bytes(resp[1:]))

    # ---------- services ----------

    def diagnostic_session_control(self, session: int) -> UdsResponse:
        return self._request(bytes([SID_DIAGNOSTIC_SESSION_CONTROL, session]))

    def ecu_reset(self, reset_type: int = 0x01) -> UdsResponse:
        return self._request(bytes([SID_ECU_RESET, reset_type]))

    def tester_present(self, suppress: bool = True) -> None:
        sub = 0x80 if suppress else 0x00
        if suppress:
            self.link.send_only(bytes([SID_TESTER_PRESENT, sub]))
        else:
            self._request(bytes([SID_TESTER_PRESENT, sub]))

    def security_access_request_seed(self, level: int) -> bytes:
        resp = self._request(bytes([SID_SECURITY_ACCESS, level]))
        # resp.data[0] echoes the level, rest is the seed
        return resp.data[1:] if len(resp.data) > 1 else b""

    def security_access_send_key(self, level: int, key: bytes) -> UdsResponse:
        return self._request(bytes([SID_SECURITY_ACCESS, level + 1]) + key)

    def read_data_by_id(self, did: int) -> bytes:
        resp = self._request(bytes([SID_READ_DATA_BY_ID, (did >> 8) & 0xFF, did & 0xFF]))
        # resp.data starts with the 2-byte DID echo
        return resp.data[2:] if len(resp.data) >= 2 else b""

    def write_data_by_id(self, did: int, value: bytes) -> UdsResponse:
        payload = bytes([SID_WRITE_DATA_BY_ID, (did >> 8) & 0xFF, did & 0xFF]) + value
        return self._request(payload)

    def routine_control(self, sub_function: int, routine_id: int, data: bytes = b"") -> UdsResponse:
        payload = bytes(
            [SID_ROUTINE_CONTROL, sub_function, (routine_id >> 8) & 0xFF, routine_id & 0xFF]
        ) + data
        return self._request(payload)

    def read_dtc(self, sub_function: int = 0x02, status_mask: int = 0xFF) -> UdsResponse:
        return self._request(bytes([SID_READ_DTC, sub_function, status_mask]))

    def clear_dtc(self, group: int = 0xFFFFFF) -> UdsResponse:
        payload = bytes([SID_CLEAR_DTC, (group >> 16) & 0xFF, (group >> 8) & 0xFF, group & 0xFF])
        return self._request(payload)

    def read_memory_by_address(self, address: int, size: int, addr_bytes: int = 4, size_bytes: int = 2) -> bytes:
        fmt = (size_bytes << 4) | addr_bytes
        payload = bytes([SID_READ_MEMORY_BY_ADDRESS, fmt])
        payload += address.to_bytes(addr_bytes, "big") + size.to_bytes(size_bytes, "big")
        resp = self._request(payload)
        return resp.data

    def raw_service(self, payload: bytes) -> UdsResponse:
        """Send an arbitrary UDS payload. Used by discovery and fuzzing."""
        return self._request(payload)

    def probe_service(self, payload: bytes) -> tuple[bool, int | None, bytes]:
        """Send a payload and report (positive, nrc, data) without raising.

        Returns positive=True with the response data, or positive=False with the
        NRC. A timeout returns (False, None, b"").
        """
        try:
            resp = self._request(payload, timeout=self.probe_timeout)
            return True, None, resp.data
        except NegativeResponse as nr:
            return False, nr.nrc, b""
        except TransportTimeout:
            return False, None, b""
        except TransportBlocked:
            # Safety refused to send it; to a probe that is simply not reachable.
            return False, None, b""
        except TransportOverflow:
            # Size refusal; to a plain probe it is just not reachable.
            return False, None, b""

    def classify_send(self, payload: bytes) -> dict:
        """Classify delivery of one payload, keeping the causes distinct.

        Returns {"transport", "nrc", "resp_len"}. transport is one of:
        delivered     the message reached the ECU and it answered. A negative
                      response still counts as delivery; the app outcome is the nrc.
        size_rejected the receiver refused the size with a flow-control overflow.
        blocked       the safety gate refused to send it.
        inconclusive  a timeout or ambiguous failure. Never a size finding.
        local_limit   the sender could not send it. ECU capacity is unknown.
"""
        try:
            resp = self._request(payload, timeout=self.timeout)
            return {"transport": "delivered", "nrc": None, "resp_len": len(resp.data)}
        except NegativeResponse as nr:
            return {"transport": "delivered", "nrc": nr.nrc, "resp_len": 0}
        except TransportOverflow:
            return {"transport": "size_rejected", "nrc": None, "resp_len": 0}
        except TransportBlocked:
            return {"transport": "blocked", "nrc": None, "resp_len": 0}
        except TransportTimeout:
            return {"transport": "inconclusive", "nrc": None, "resp_len": 0}
        except Exception:
            return {"transport": "local_limit", "nrc": None, "resp_len": 0}
