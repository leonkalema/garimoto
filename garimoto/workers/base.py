"""Worker base, context, and registry.

A worker runs one kind of test against the target. It reads and writes the two
graphs, captures evidence, and records findings. Workers never touch the bus
directly for a state-changing action without asking the safety gate first.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..agent.graph import AssetGraph, ExplorationGraph, Finding
from ..config import Config
from ..evidence.store import EvidenceStore, FrameLog
from ..evidence.audit import AuditLog
from ..protocol.obd import ObdClient
from ..protocol.uds import UdsClient
from ..safety.interlocks import SafetyGate
from ..transport.base import CanBus


@dataclass
class WorkerContext:
    config: Config
    uds: UdsClient
    obd: ObdClient
    assets: AssetGraph
    exploration: ExplorationGraph
    evidence: EvidenceStore
    frames: FrameLog
    audit: AuditLog
    safety: SafetyGate
    # Raw CAN port, when the transport exposes one. Bus-wide discovery needs it.
    # None for links that have no CAN layer (for example DoIP).
    can_bus: CanBus | None = None
    # Shared across workers in a run: the coverage tracker (set by the agent).
    coverage: "object | None" = None

    def cover(self, category: str, item: str, result: str) -> None:
        """Record that an item was tested, with its outcome. No-op if unset."""
        if self.coverage is not None:
            self.coverage.mark(category, item, result)

    def cover_skip(self, category: str, reason: str) -> None:
        if self.coverage is not None:
            self.coverage.skip(category, reason)

    def finding(
        self,
        title: str,
        severity: str,
        detail: str,
        *,
        asset_keys=None,
        evidence_ids=None,
        r155_class: str = "",
        cwe: str = "",
    ) -> Finding:
        f = Finding(
            title=title,
            severity=severity,
            detail=detail,
            asset_keys=list(asset_keys or []),
            evidence_ids=list(evidence_ids or []),
            r155_class=r155_class,
            cwe=cwe,
        )
        self.exploration.add_finding(f)
        self.audit.append("finding", title, severity=severity)
        return f


class Worker:
    name: str = "worker"
    description: str = ""

    def run(self, ctx: WorkerContext) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


_REGISTRY: dict[str, Worker] = {}


def register(worker: Worker) -> Worker:
    _REGISTRY[worker.name] = worker
    return worker


def registry() -> dict[str, Worker]:
    return dict(_REGISTRY)


def get_worker(name: str) -> Worker | None:
    return _REGISTRY.get(name)
