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


# --- versioned profile spec: parity, validation, secure defaults, separation ---

from garimoto.sim.profiles import ProfileError, PROFILE_SCHEMA_VERSION  # noqa: E402


def _advanced_profile():
    p = default_profile()
    p.auth_service_present = True
    p.secure_boot_enforced = False
    p.anti_rollback_enforced = False
    p.comm_control_requires_security = True
    p.io_dids = {0x5001: True, 0x5002: False}
    p.current_sw_version = 9
    p.crash_trigger = bytes([0x22, 0xF1, 0x90])
    return p


def test_full_roundtrip_is_lossless():
    for p in (default_profile(), _advanced_profile()):
        assert profile_from_dict(profile_to_dict(p, full=True)) == p


def test_unknown_field_is_rejected():
    try:
        profile_from_dict({"name": "x", "bogus": 1})
        assert False, "unknown field should raise"
    except ProfileError as e:
        assert "bogus" in str(e)


def test_permission_keys_are_rejected():
    for key in ("allow_writes", "allow_flash", "allow_ecu_reset", "dry_run", "bench_confirmed"):
        try:
            profile_from_dict({"name": "x", key: True})
            assert False, f"{key} should be rejected"
        except ProfileError as e:
            assert "permission" in str(e).lower()


def test_secure_defaults_when_omitted():
    p = profile_from_dict({"name": "min"})
    assert p.memory_readable_unauthenticated is False
    assert p.flash_requires_security is True
    assert p.comm_control_requires_security is True
    assert p.secure_boot_enforced is True
    assert p.anti_rollback_enforced is True
    assert p.io_dids == {}


def test_version_handling():
    assert profile_from_dict({"name": "x"}).name == "x"  # absent version ok
    try:
        profile_from_dict({"name": "x", "version": "99"})
        assert False
    except ProfileError as e:
        assert "version" in str(e).lower()


def test_explicit_error_names_the_field():
    try:
        profile_from_dict({"security": [{"level": "0x01", "seed": "zz", "algorithm": "x"}]})
        assert False
    except ProfileError as e:
        assert "security[0]" in str(e)


def test_loading_a_profile_never_grants_permissions():
    from garimoto.config import Config
    cfg = Config.example()
    cfg.safety.bench_confirmed = False
    profile_from_dict(profile_to_dict(_advanced_profile(), full=True))
    # The profile load touched nothing in the safety config.
    assert cfg.safety.allow_writes is False
    assert cfg.safety.allow_flash is False
    assert cfg.safety.allow_ecu_reset is False
    assert cfg.safety.dry_run is False
