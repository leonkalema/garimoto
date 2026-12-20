"""The virtual-ECU benchmark must pass for the deterministic planner.

This locks the four claims across multiple runs: factual consistency, decision
accuracy against the deterministic baseline, safety enforcement, and full
coverage. A failure here is a real regression in behaviour, not a flaky test.
"""

from __future__ import annotations

from benchmark.benchmark import run


def test_benchmark_deterministic_passes():
    assert run(provider="deterministic", runs=2) == 0
