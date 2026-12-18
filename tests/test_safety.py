"""Safety gate and interlocks."""

from __future__ import annotations

import pytest

from garimoto.config import SafetyConfig
from garimoto.safety.interlocks import SafetyGate, SafetyViolation, READ, WRITE, RESET, FLASH


def test_reads_always_allowed():
    gate = SafetyGate(SafetyConfig())
    ok, _ = gate.allows(READ)
    assert ok


def test_require_bench_blocks_without_confirmation():
    gate = SafetyGate(SafetyConfig(bench_confirmed=False))
    with pytest.raises(SafetyViolation):
        gate.require_bench()


def test_writes_blocked_by_default_even_on_bench():
    gate = SafetyGate(SafetyConfig(bench_confirmed=True))
    ok, reason = gate.allows(WRITE)
    assert not ok
    assert "writes not enabled" in reason


def test_writes_allowed_when_enabled():
    gate = SafetyGate(SafetyConfig(bench_confirmed=True, allow_writes=True))
    ok, _ = gate.allows(WRITE)
    assert ok


def test_dry_run_blocks_state_changes():
    gate = SafetyGate(SafetyConfig(bench_confirmed=True, allow_writes=True, dry_run=True))
    ok, reason = gate.allows(WRITE)
    assert not ok
    assert "dry-run" in reason


def test_reset_and_flash_gated_independently():
    gate = SafetyGate(SafetyConfig(bench_confirmed=True, allow_writes=True))
    assert not gate.allows(RESET)[0]
    assert not gate.allows(FLASH)[0]
    gate2 = SafetyGate(SafetyConfig(bench_confirmed=True, allow_ecu_reset=True, allow_flash=True))
    assert gate2.allows(RESET)[0]
    assert gate2.allows(FLASH)[0]


def test_check_raises():
    gate = SafetyGate(SafetyConfig(bench_confirmed=True))
    with pytest.raises(SafetyViolation):
        gate.check(WRITE)
