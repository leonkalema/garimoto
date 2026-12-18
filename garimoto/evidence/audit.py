"""Hash-chained audit log.

Every agent decision and operator approval appends an entry. Each entry carries
the SHA-256 of the previous entry, so the log cannot be edited after the fact
without breaking the chain. verify() walks the chain and reports the first break.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, asdict

GENESIS = "0" * 64


@dataclass
class AuditEntry:
    kind: str                 # decision | approval | action | finding | note
    message: str
    data: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    prev_hash: str = GENESIS
    hash: str = ""

    def compute_hash(self) -> str:
        body = json.dumps(
            {
                "kind": self.kind,
                "message": self.message,
                "data": self.data,
                "timestamp": round(self.timestamp, 6),
                "prev_hash": self.prev_hash,
            },
            sort_keys=True,
        ).encode()
        return hashlib.sha256(body).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    def append(self, kind: str, message: str, **data) -> AuditEntry:
        prev = self.entries[-1].hash if self.entries else GENESIS
        entry = AuditEntry(kind=kind, message=message, data=data, prev_hash=prev)
        entry.hash = entry.compute_hash()
        self.entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, int]:
        """Return (ok, first_bad_index). first_bad_index is -1 when ok."""
        prev = GENESIS
        for i, entry in enumerate(self.entries):
            if entry.prev_hash != prev:
                return False, i
            if entry.hash != entry.compute_hash():
                return False, i
            prev = entry.hash
        return True, -1

    def to_dict(self) -> dict:
        return {"audit": [asdict(e) for e in self.entries]}
