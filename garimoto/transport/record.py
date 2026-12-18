"""A DiagLink wrapper that records every payload to a FrameLog.

Wrap the real link with this so the run captures the full request/response
traffic. The report's replay file is built from this, so any finding can be
reproduced payload for payload.
"""

from __future__ import annotations

from .base import DiagLink


class RecordingLink(DiagLink):
    def __init__(self, inner: DiagLink, frame_log) -> None:
        self.inner = inner
        self.frames = frame_log

    def request(self, payload: bytes, timeout: float = 2.0) -> bytes:
        self.frames.record("tx", payload)
        try:
            resp = self.inner.request(payload, timeout=timeout)
        except Exception:
            self.frames.record("rx", b"")  # no response captured
            raise
        self.frames.record("rx", resp)
        return resp

    def send_only(self, payload: bytes) -> None:
        self.frames.record("tx", payload)
        self.inner.send_only(payload)

    # recv_payload is used by the UDS client for response-pending handling.
    def recv_payload(self, timeout: float = 2.0) -> bytes:
        resp = self.inner.recv_payload(timeout=timeout)  # type: ignore[attr-defined]
        self.frames.record("rx", resp)
        return resp

    def close(self) -> None:
        self.inner.close()
