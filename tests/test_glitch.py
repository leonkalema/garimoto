"""Glitch-campaign scaffold."""

from __future__ import annotations

import pytest

from garimoto.glitch import MockGlitcher, GlitchCampaign, GlitchParams, sweep


def _campaign(vuln_eo, vuln_w, grid):
    glitcher = MockGlitcher(vulnerable_ext_offset=vuln_eo, vulnerable_width=vuln_w)

    def attempt() -> bool:
        return glitcher.fault_lands()

    return GlitchCampaign(glitcher, attempt).run(grid), glitcher


def test_campaign_finds_vulnerable_window():
    grid = sweep(ext_offsets=range(0, 60, 5), widths=range(1, 12))
    result, _ = _campaign(range(40, 45), range(7, 9), grid)
    assert result.found
    assert result.winner.ext_offset in range(40, 45)
    assert result.winner.width in range(7, 9)


def test_campaign_stops_on_first_success():
    grid = sweep(ext_offsets=range(0, 60, 5), widths=range(1, 12))
    result, glitcher = _campaign(range(40, 45), range(7, 9), grid)
    # It should not have swept the whole grid after a hit.
    assert len(result.attempts) < len(grid)
    assert result.attempts[-1].succeeded


def test_campaign_reports_none_when_out_of_range():
    grid = sweep(ext_offsets=range(0, 20, 5), widths=range(1, 5))
    result, _ = _campaign(range(40, 45), range(7, 9), grid)  # window not in grid
    assert not result.found
    assert len(result.attempts) == len(grid)


def test_sweep_grid_size():
    grid = sweep(ext_offsets=range(0, 10, 5), widths=range(1, 4))
    assert len(grid) == 2 * 3
    assert all(isinstance(p, GlitchParams) for p in grid)


def test_chipwhisperer_backend_guarded():
    from garimoto.glitch import ChipWhispererGlitcher

    with pytest.raises(RuntimeError):
        ChipWhispererGlitcher()  # chipwhisperer not installed here
