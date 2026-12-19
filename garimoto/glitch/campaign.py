"""Glitch campaign: sweep parameters, synced to a UDS step.

The campaign arms the glitcher with each parameter set, runs one attempt at the
target operation, and watches for the operation to succeed where it should fail.
A success means the fault landed and bypassed the check.

The attempt callable is the sync point. On real hardware it does the UDS step
that pulls the trigger line: arm, send the key, read the response. GariMoto
supplies the loop and the parameter sweep; the attempt and the glitcher are the
bench.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .controller import GlitchController, GlitchParams


@dataclass
class GlitchAttempt:
    params: GlitchParams
    succeeded: bool
    note: str = ""


@dataclass
class GlitchResult:
    attempts: list[GlitchAttempt] = field(default_factory=list)
    winner: GlitchParams | None = None

    @property
    def found(self) -> bool:
        return self.winner is not None

    def summary(self) -> str:
        if self.found:
            return f"glitch landed after {len(self.attempts)} attempts at {self.winner.label()}"
        return f"no glitch landed in {len(self.attempts)} attempts"


class GlitchCampaign:
    """Sweep a glitch parameter grid against one target operation.

    attempt() runs the operation under the armed glitch and returns True if the
    ECU did the thing it should have refused (the check was bypassed).
    """

    def __init__(
        self,
        controller: GlitchController,
        attempt: Callable[[], bool],
        *,
        stop_on_first: bool = True,
        settle_sec: float = 0.0,
    ) -> None:
        self.controller = controller
        self.attempt = attempt
        self.stop_on_first = stop_on_first
        self.settle_sec = settle_sec

    def run(self, grid: list[GlitchParams]) -> GlitchResult:
        result = GlitchResult()
        for params in grid:
            self.controller.arm(params)
            if self.settle_sec:
                time.sleep(self.settle_sec)
            try:
                ok = bool(self.attempt())
            except Exception as exc:
                result.attempts.append(GlitchAttempt(params, False, note=f"error: {exc}"))
                self.controller.disarm()
                continue
            self.controller.disarm()
            result.attempts.append(GlitchAttempt(params, ok))
            if ok:
                result.winner = params
                if self.stop_on_first:
                    break
        return result
