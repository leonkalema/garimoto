"""ECU profile JSON load/save."""

from __future__ import annotations

import json
from pathlib import Path

from garimoto.sim.profiles import (
    default_profile,
    profile_from_dict,
    profile_to_dict,
    profile_from_file,
    _as_bytes,
    _bytes_repr,
)
from garimoto.config import Config
from garimoto.runner import run_against_sim


def test_roundtrip_default_profile():
    d = profile_to_dict(default_profile())
    p = profile_from_dict(d)
    assert p.dids[0xF190].value == b"WVWZZZ1KZAW000001"
    assert len(p.security) == len(default_profile().security)
    assert 0x23 in p.supported_services


def test_byte_forms():
    assert _as_bytes("11223344") == b"\x11\x22\x33\x44"
    assert _as_bytes("ascii:AB") == b"AB"
    assert _as_bytes([1, 2, 3]) == b"\x01\x02\x03"
    assert _bytes_repr(b"AB").startswith("ascii:")
    assert _bytes_repr(b"\x00\xff") == "00ff"


def test_load_custom_profile_and_run(tmp_path: Path):
    prof = {
        "name": "CustomECU",
        "sessions": ["0x01", "0x03"],
        "supported_services": ["0x10", "0x22", "0x27", "0x3E"],
        "security": [
            {"level": "0x01", "seed": "11223344", "algorithm": "xor55", "required_session": "0x03"}
        ],
        "dids": {
            "0xF190": {"value": "ascii:CUSTOMVIN123", "readable_in": ["0x01", "0x03"]},
            "0xF1A0": {"value": "ascii:SECRET-KEY", "readable_in": ["0x01", "0x03"], "sensitive": True},
        },
        "routines": {},
        "dtcs": [],
        "memory_readable_unauthenticated": False,
    }
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(prof))

    loaded = profile_from_file(path)
    assert loaded.name == "CustomECU"
    assert loaded.dids[0xF190].value == b"CUSTOMVIN123"

    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.target.profile_path = str(path)
    result = run_against_sim(cfg)
    # The secret DID is readable unauthenticated in this custom profile.
    titles = [f.title for f in result.exploration.findings]
    assert any("Sensitive data readable without authentication" in t for t in titles)
