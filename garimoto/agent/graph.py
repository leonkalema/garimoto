"""The two graphs that hold a run's knowledge.

Asset graph: what exists on the target. ECU, services, DIDs, routines, sessions,
security levels. One source of truth.

Exploration graph: what the run tried and what it proved. Goals spawn intents,
intents yield facts, facts can prove findings.

Anchors tie an exploration node to the assets it touched, so every finding
points back to concrete things on the bus.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field, asdict
from typing import Any

_counter = itertools.count(1)


def _node_id(prefix: str) -> str:
    return f"{prefix}-{next(_counter)}"


# ---------------- asset graph ----------------

@dataclass
class Asset:
    kind: str                       # ecu | service | did | routine | session | seclevel
    key: str                        # stable identity, e.g. "service:0x22"
    label: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: _node_id("asset"))


class AssetGraph:
    def __init__(self) -> None:
        self._by_key: dict[str, Asset] = {}

    def upsert(self, kind: str, key: str, label: str = "", **attrs) -> Asset:
        existing = self._by_key.get(key)
        if existing:
            existing.attrs.update(attrs)
            if label:
                existing.label = label
            return existing
        asset = Asset(kind=kind, key=key, label=label or key, attrs=dict(attrs))
        self._by_key[key] = asset
        return asset

    def get(self, key: str) -> Asset | None:
        return self._by_key.get(key)

    def all(self, kind: str | None = None) -> list[Asset]:
        items = list(self._by_key.values())
        return [a for a in items if kind is None or a.kind == kind]

    def to_dict(self) -> dict[str, Any]:
        return {"assets": [asdict(a) for a in self._by_key.values()]}


# ---------------- exploration graph ----------------

@dataclass
class ExplorationNode:
    kind: str                       # goal | intent | fact | finding
    text: str
    attrs: dict[str, Any] = field(default_factory=dict)
    anchors: list[str] = field(default_factory=list)   # asset ids
    parents: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: _node_id("node"))


@dataclass
class Finding:
    title: str
    severity: str                   # info | low | medium | high | critical
    detail: str
    asset_keys: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    r155_class: str = ""
    cwe: str = ""
    confirmed: bool = False
    id: str = field(default_factory=lambda: _node_id("finding"))


class ExplorationGraph:
    def __init__(self, goal_text: str) -> None:
        self.goal = ExplorationNode(kind="goal", text=goal_text)
        self.nodes: dict[str, ExplorationNode] = {self.goal.id: self.goal}
        self.findings: list[Finding] = []
        # Structured side output a worker can attach for the report, by key.
        self.extras: dict = {}

    def add_intent(self, text: str, parent: str | None = None, **attrs) -> ExplorationNode:
        node = ExplorationNode(
            kind="intent", text=text, attrs=dict(attrs), parents=[parent or self.goal.id]
        )
        self.nodes[node.id] = node
        return node

    def add_fact(self, text: str, parent: str, anchors: list[str] | None = None, **attrs) -> ExplorationNode:
        node = ExplorationNode(
            kind="fact", text=text, attrs=dict(attrs),
            parents=[parent], anchors=anchors or [],
        )
        self.nodes[node.id] = node
        return node

    def add_finding(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": asdict(self.goal),
            "nodes": [asdict(n) for n in self.nodes.values()],
            "findings": [asdict(f) for f in self.findings],
        }
