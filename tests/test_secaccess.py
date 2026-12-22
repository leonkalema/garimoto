"""Security access attacks the algorithm, not just classifies it.

The library cracks weak seed-key schemes including rotate-then-xor. One pair is
enough to derive such a scheme. A real keyed MAC resists both, and the worker
then names the firmware and glitch paths instead of calling it done.
"""

from __future__ import annotations

from garimoto.knowledge.seedkey import build_library, derive_transform
from garimoto.sim.profiles import key_for_seed, default_profile
from garimoto.sim import SimHarness
from garimoto.config import Config
from garimoto.agent.core import Agent

SEED = bytes([0x12, 0x34, 0x56, 0x78])


def test_library_cracks_oem2():
    target = key_for_seed("oem2", SEED)
    hits = [n for n, f in build_library().items() if f(SEED) == target]
    assert "rotl1 xor 0x5A" in hits


def test_derive_recovers_oem2_from_one_pair():
    target = key_for_seed("oem2", SEED)
    got = derive_transform(SEED, target)
    assert got is not None and got[0] == "rotl1 xor 0x5A"


def test_hmac256_resists_library_and_derivation():
    h = key_for_seed("hmac256", SEED)
    assert not any(f(SEED) == h for f in build_library().values())
    assert derive_transform(SEED, h) is None


def _run(profile):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=profile)
    try:
        return [f.title for f in Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run().exploration.findings]
    finally:
        sim.close()


def test_weak_ecu_oem2_level_is_cracked():
    titles = _run(default_profile())
    assert any("Guessable security access algorithm (level 0x05)" in t for t in titles)


def test_strong_ecu_names_the_attack_path():
    p = default_profile()
    for lvl in p.security:
        lvl.algorithm = "hmac256"
    titles = _run(p)
    assert not any("Guessable security access algorithm" in t for t in titles)
    assert any("resisted protocol attacks" in t for t in titles)
