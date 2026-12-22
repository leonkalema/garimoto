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
    # Not in the blind library.
    assert not any(f(SEED) == h for f in build_library().values())
    # One pair yields a candidate pad, but a keyed MAC does not generalize: the
    # candidate fails on a different seed. That is what makes it sound.
    got = derive_transform(SEED, h)
    other = bytes([0x11, 0x22, 0x33, 0x44])
    assert got is None or got[1](other) != key_for_seed("hmac256", other)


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


def test_derive_recovers_arbitrary_xor_pad():
    seed = bytes([0xDE, 0xAD, 0xBE, 0xEF])
    key = key_for_seed("xor_secret", seed)
    got = derive_transform(seed, key)
    assert got is not None and got[0].startswith("xor-pad")
    # the recovered transform generalizes to a different seed
    other = bytes([1, 2, 3, 4])
    assert got[1](other) == key_for_seed("xor_secret", other)


def _run_profile(p):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=p)
    try:
        return [f.title for f in Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run().exploration.findings]
    finally:
        sim.close()


def test_firmware_recovery_unlocks_custom_algorithm():
    p = default_profile()
    p.security[0].algorithm = "xor_secret"      # blind library cannot guess it
    p.memory_readable_unauthenticated = True     # but firmware is readable
    titles = _run_profile(p)
    assert any("recovered from unauthenticated firmware read" in t for t in titles)


def test_firmware_recovery_needs_unauthenticated_read():
    p = default_profile()
    p.security[0].algorithm = "xor_secret"
    p.memory_readable_unauthenticated = False     # no read weakness, no chain
    titles = _run_profile(p)
    assert not any("recovered from unauthenticated firmware read" in t for t in titles)


def test_keyed_mac_resists_even_with_readable_firmware():
    p = default_profile()
    for lvl in p.security:
        lvl.algorithm = "hmac256"
    p.memory_readable_unauthenticated = True       # readable, but the MAC secret is not in the vector
    titles = _run_profile(p)
    assert not any("Guessable security access algorithm" in t for t in titles)
    assert not any("recovered from unauthenticated firmware read" in t for t in titles)
    assert any("resisted protocol attacks" in t for t in titles)


def _run_budget(p, budget):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    cfg.safety.secaccess_brute_budget = budget
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=p)
    try:
        return [f.title for f in Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run().exploration.findings]
    finally:
        sim.close()


def test_brute_forces_small_key_space():
    p = default_profile()
    p.memory_readable_unauthenticated = False          # no firmware chain
    p.security[0].seed = bytes([0x10, 0x10])            # 2-byte key the library misses
    p.security[0].algorithm = "xor_secret"
    titles = _run_budget(p, 65536)
    assert any("found by brute force" in t for t in titles)


def test_brute_skips_space_larger_than_budget():
    p = default_profile()
    p.memory_readable_unauthenticated = False
    p.security[0].algorithm = "xor_secret"             # 4-byte seed: space 4.3 billion
    titles = _run_budget(p, 100000)                    # budget far below the space
    assert not any("found by brute force" in t for t in titles)


def test_brute_disabled_by_default():
    p = default_profile()
    p.memory_readable_unauthenticated = False
    p.security[0].seed = bytes([0x10, 0x10])
    p.security[0].algorithm = "xor_secret"
    titles = _run_budget(p, 0)                          # no budget, no brute
    assert not any("found by brute force" in t for t in titles)


def test_lockout_stops_the_attack():
    p = default_profile()
    for lvl in p.security:
        lvl.algorithm = "hmac256"              # never unlocks, every key fails
    p.memory_readable_unauthenticated = False
    p.secaccess_max_attempts = 3               # lock after three bad keys
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=p)
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    facts = [n.text for n in res.exploration.nodes.values() if n.kind == "fact"]
    assert any("locked" in f.lower() for f in facts)
    assert not any("Guessable" in f.title for f in res.exploration.findings)
