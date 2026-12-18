"""Coverage tracker.

Records what the run actually tested, by category, with the outcome for each
item. The report turns this into a coverage view so a reader can see not just
the findings but what ground was covered and what was skipped.
"""

from __future__ import annotations

from collections import Counter


class Coverage:
    def __init__(self) -> None:
        # category -> { item_label: result }
        self.items: dict[str, dict[str, str]] = {}
        # categories the run deliberately skipped, with a reason.
        self.skipped: dict[str, str] = {}

    def mark(self, category: str, item: str, result: str) -> None:
        self.items.setdefault(category, {})[item] = result

    def skip(self, category: str, reason: str) -> None:
        self.skipped[category] = reason

    def to_dict(self) -> dict:
        matrix = {}
        for category, items in self.items.items():
            counts = Counter(items.values())
            matrix[category] = {
                "tested": len(items),
                "by_result": dict(counts),
                "items": items,
            }
        return {"matrix": matrix, "skipped": self.skipped}

    def summary(self) -> str:
        parts = []
        for category, items in sorted(self.items.items()):
            parts.append(f"{category}: {len(items)} tested")
        for category, reason in sorted(self.skipped.items()):
            parts.append(f"{category}: skipped ({reason})")
        return "; ".join(parts) if parts else "nothing recorded"
