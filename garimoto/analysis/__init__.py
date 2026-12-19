"""Static-analysis handoff. Prepares an extracted firmware image for Ghidra."""

from __future__ import annotations

from .ghidra import find_ghidra, write_handoff, run_headless
from . import openocd

__all__ = ["find_ghidra", "write_handoff", "run_headless", "openocd"]
