"""Run budgets. Keep an autonomous run bounded in turns, tokens and request rate."""

from __future__ import annotations

import time

from ..config import BudgetConfig


class BudgetExceeded(Exception):
    pass


class Budget:
    def __init__(self, cfg: BudgetConfig) -> None:
        self.cfg = cfg
        self.turns = 0
        self._last_request = 0.0

    def tick_turn(self) -> None:
        self.turns += 1
        if self.turns > self.cfg.max_turns:
            raise BudgetExceeded(f"max turns reached ({self.cfg.max_turns})")

    def check_tokens(self, used: int) -> None:
        if used > self.cfg.max_llm_tokens:
            raise BudgetExceeded(f"token budget reached ({self.cfg.max_llm_tokens})")

    def throttle(self) -> None:
        """Enforce the per-second request rate."""
        if self.cfg.request_rate_per_sec <= 0:
            return
        min_gap = 1.0 / self.cfg.request_rate_per_sec
        now = time.monotonic()
        gap = now - self._last_request
        if gap < min_gap:
            time.sleep(min_gap - gap)
        self._last_request = time.monotonic()
