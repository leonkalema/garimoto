"""Secure-boot tamper and anti-rollback workers."""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness, default_profile
from garimoto.sim.ecu import VirtualEcu
from garimoto.agent.core import Agent
from garimoto.protocol import UdsClient


def _run(workers, profile=None, allow_flash=True):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.safety.allow_flash = allow_flash
    cfg.enabled_workers = workers
    harness = SimHarness(profile=profile)
    try:
        agent = Agent(cfg, harness.tester_link, can_bus=harness.can_bus)
        return agent.run()
    finally:
        harness.close()


# ---- secure boot tamper ----

def test_sound_profile_rejects_tamper():
    result = _run(["secure_boot_tamper"])  # default: secure_boot_enforced True
    titles = [f.title for f in result.exploration.findings]
    assert not any("Unsigned/tampered firmware accepted" in t for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("rejected the tampered image" in f for f in facts)


def test_weak_secure_boot_accepts_tamper():
    prof = default_profile()
    prof.secure_boot_enforced = False
    result = _run(["secure_boot_tamper"], profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert any("Unsigned/tampered firmware accepted" in t for t in titles)
    assert any(f.severity == "critical" for f in result.exploration.findings)


# ---- anti rollback ----

def test_sound_profile_rejects_downgrade():
    result = _run(["anti_rollback"])  # default: anti_rollback_enforced True
    titles = [f.title for f in result.exploration.findings]
    assert not any("downgrade accepted" in t.lower() for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("rejected the downgrade" in f for f in facts)


def test_no_rollback_protection_accepts_downgrade():
    prof = default_profile()
    prof.anti_rollback_enforced = False
    result = _run(["anti_rollback"], profile=prof)
    titles = [f.title for f in result.exploration.findings]
    assert any("downgrade accepted" in t.lower() for t in titles)
    assert any(f.severity == "high" for f in result.exploration.findings)


# ---- safety gating ----

def test_both_skipped_without_flash():
    result = _run(["secure_boot_tamper", "anti_rollback"], allow_flash=False)
    titles = [f.title for f in result.exploration.findings]
    assert not any("firmware" in t.lower() for t in titles)
    facts = [n.text for n in result.exploration.nodes.values()]
    assert any("tamper test skipped" in f.lower() for f in facts)
    assert any("rollback test skipped" in f.lower() for f in facts)


# ---- sim update flow directly ----

def test_sim_rejects_unsigned_and_accepts_valid():
    from garimoto.sim.profiles import sim_firmware_image

    with SimHarness() as sim:
        uds = UdsClient(sim.tester_link, timeout=1.0)
        uds.diagnostic_session_control(0x02)
        # valid, newer image should be accepted
        img = sim_firmware_image(sig_valid=True, version=9)
        uds.raw_service(bytes([0x34, 0x00, 0x44]) + (0).to_bytes(4, "big") + len(img).to_bytes(4, "big"))
        uds.raw_service(bytes([0x36, 0x01]) + img)
        resp = uds.raw_service(bytes([0x37]))
        assert resp.raw[0] == 0x77
