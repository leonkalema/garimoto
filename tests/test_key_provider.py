"""Key-provider hook: loader forms and an end-to-end unlock of a sound level."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.keyprovider import load_key_provider, _CallableProvider
from garimoto.runner import run_against_sim


# A provider that knows the sim's sound oem2 algorithm (level 0x05).
def oem2_key(level: int, seed: bytes) -> bytes | None:
    if level != 0x05:
        return None
    return bytes((((b << 1) | (b >> 7)) & 0xFF) ^ 0x5A for b in seed)


class Oem2Provider:
    def derive_key(self, level: int, seed: bytes):
        return oem2_key(level, seed)


def test_loader_module_attr():
    p = load_key_provider("tests.test_key_provider:oem2_key")
    assert isinstance(p, _CallableProvider)
    assert p.derive_key(0x05, b"\x01\x02") is not None


def test_loader_class_instantiated():
    p = load_key_provider("tests.test_key_provider:Oem2Provider")
    assert p.derive_key(0x05, b"\x01") is not None


def test_loader_empty_is_none():
    assert load_key_provider("") is None


def test_weak_checks_do_not_unlock_sound_level():
    # Without a provider, the sound oem2 level 0x05 must not unlock.
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    result = run_against_sim(cfg)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert not any("0x05 unlocked" in f for f in facts)
    assert not any("Level 0x05" in f and "provider" in f for f in facts)


def test_provider_unlocks_sound_level():
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.key_provider = "tests.test_key_provider:Oem2Provider"
    result = run_against_sim(cfg)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("0x05 unlocked with the supplied key provider" in f for f in facts)
    # Provider unlock is NOT a vulnerability finding.
    titles = [f.title for f in result.exploration.findings]
    assert not any("0x05" in t and "Guessable" in t for t in titles)
