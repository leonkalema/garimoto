"""Glitch controller abstraction.

GariMoto is the brain of a fault-injection campaign. It drives the UDS exchange
and arms a glitcher to fire at the exact moment the ECU checks something, like
the security-access key or the secure-boot signature. The glitcher itself is
hardware you connect. GariMoto does not produce the fault, and it cannot.

A controller sets glitch parameters and arms the fault. On real hardware the
glitch fires when the ECU operation pulls the trigger line. Two backends:

- ChipWhispererGlitcher: drives a ChipWhisperer scope. Lazy import, no test here.
- MockGlitcher: deterministic, for testing the campaign logic. It models a
  vulnerable parameter window so the sweep has something to find.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class GlitchParams:
    """One point in the glitch parameter space."""

    ext_offset: int = 0   # cycles after the trigger before the glitch
    width: int = 1        # glitch width
    offset: int = 0       # glitch phase offset
    repeat: int = 1       # pulses

    def label(self) -> str:
        return f"ext_offset={self.ext_offset} width={self.width} offset={self.offset} repeat={self.repeat}"


class GlitchController(Protocol):
    def arm(self, params: GlitchParams) -> None: ...

    def disarm(self) -> None: ...

    @property
    def last_params(self) -> GlitchParams | None: ...


class MockGlitcher:
    """A deterministic glitcher for tests. A chosen window 'lands' the fault."""

    def __init__(self, vulnerable_ext_offset: range, vulnerable_width: range) -> None:
        self._vuln_eo = vulnerable_ext_offset
        self._vuln_w = vulnerable_width
        self._last: GlitchParams | None = None
        self.arm_count = 0

    def arm(self, params: GlitchParams) -> None:
        self._last = params
        self.arm_count += 1

    def disarm(self) -> None:
        pass

    @property
    def last_params(self) -> GlitchParams | None:
        return self._last

    def fault_lands(self) -> bool:
        """True when the armed params sit in the vulnerable window."""
        p = self._last
        if p is None:
            return False
        return p.ext_offset in self._vuln_eo and p.width in self._vuln_w


class ChipWhispererGlitcher:  # pragma: no cover - needs hardware
    """Drives a ChipWhisperer scope for voltage or clock glitching.

    Install chipwhisperer and connect the scope and the ECU. This sets the glitch
    parameters and arms the scope; the fault fires on the trigger the ECU
    operation raises. Validate on your bench.
    """

    def __init__(self, glitch_type: str = "clock") -> None:
        try:
            import chipwhisperer as cw  # type: ignore
        except ImportError as exc:
            raise RuntimeError("chipwhisperer not installed. pip install chipwhisperer") from exc
        self._cw = cw
        self._scope = cw.scope()
        self._scope.default_setup()
        self._glitch_type = glitch_type
        self._last: GlitchParams | None = None

    def arm(self, params: GlitchParams) -> None:
        g = self._scope.glitch
        g.ext_offset = params.ext_offset
        g.width = params.width
        g.offset = params.offset
        g.repeat = params.repeat
        self._scope.arm()
        self._last = params

    def disarm(self) -> None:
        try:
            self._scope.glitch.disable()
        except Exception:
            pass

    @property
    def last_params(self) -> GlitchParams | None:
        return self._last


def sweep(ext_offsets, widths, offset: int = 0, repeat: int = 1) -> list[GlitchParams]:
    """Build a parameter grid to sweep."""
    grid = []
    for eo in ext_offsets:
        for w in widths:
            grid.append(GlitchParams(ext_offset=eo, width=w, offset=offset, repeat=repeat))
    return grid
