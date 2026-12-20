"""A DiagLink wrapper that enforces the safety gate at the wire.

This is the single chokepoint. Whatever worker builds a request, a denied-class
service id is refused here before it reaches the inner link, so a denied
operation never touches the ECU. Blocks are recorded in the audit log. Wrap the
recording link with this, so a blocked payload is not even recorded as sent.
"""

from __future__ import annotations

from .base import DiagLink, TransportBlocked


class SafetyLink(DiagLink):
    def __init__(self, inner: DiagLink, gate, audit=None) -> None:
        self.inner = inner
        self.gate = gate
        self.audit = audit

    def _guard(self, payload: bytes) -> None:
        if not payload:
            return
        sid = payload[0]
        ok, reason = self.gate.sid_allowed(sid)
        if not ok:
            if self.audit is not None:
                self.audit.append(
                    "decision", "transport blocked a denied request",
                    sid=hex(sid), reason=reason,
                )
            raise TransportBlocked(f"SID {hex(sid)} blocked: {reason}")

    def request(self, payload: bytes, timeout: float = 2.0) -> bytes:
        self._guard(payload)
        return self.inner.request(payload, timeout=timeout)

    def send_only(self, payload: bytes) -> None:
        self._guard(payload)
        self.inner.send_only(payload)

    def recv_payload(self, timeout: float = 2.0) -> bytes:
        return self.inner.recv_payload(timeout=timeout)  # type: ignore[attr-defined]

    def close(self) -> None:
        self.inner.close()
