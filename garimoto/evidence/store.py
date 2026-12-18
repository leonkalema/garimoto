"""Evidence store. Every finding points to captured bytes with a SHA-256.

An evidence item records a request payload, a response payload, and a note. Its
id is the SHA-256 of the canonical record, so a finding that cites an id can be
checked against the raw bytes later. The frame log keeps the full ISO-TP payload
traffic for replay.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, asdict


@dataclass
class EvidenceItem:
    note: str
    request: str          # hex
    response: str         # hex
    worker: str = ""
    timestamp: float = field(default_factory=time.time)
    id: str = ""

    def compute_id(self) -> str:
        record = json.dumps(
            {"note": self.note, "request": self.request, "response": self.response, "worker": self.worker},
            sort_keys=True,
        ).encode()
        return hashlib.sha256(record).hexdigest()


class EvidenceStore:
    def __init__(self) -> None:
        self.items: list[EvidenceItem] = []

    def add(self, note: str, request: bytes, response: bytes, worker: str = "") -> EvidenceItem:
        item = EvidenceItem(
            note=note,
            request=request.hex(),
            response=response.hex(),
            worker=worker,
        )
        item.id = item.compute_id()
        self.items.append(item)
        return item

    def verify(self) -> bool:
        """Re-hash every item. True if all ids still match their content."""
        return all(item.id == item.compute_id() for item in self.items)

    def to_dict(self) -> dict:
        return {"evidence": [asdict(i) for i in self.items]}


class FrameLog:
    """A record of raw payloads sent and received, for replay."""

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def record(self, direction: str, payload: bytes) -> None:
        self.entries.append(
            {"t": time.time(), "dir": direction, "payload": payload.hex()}
        )

    def to_dict(self) -> dict:
        return {"frames": self.entries}
