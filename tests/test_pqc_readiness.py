"""pqc_readiness worker: transport carrying capacity, never a crypto claim.

Fixtures run on the virtual ECU with no hardware, keys or LLM. A size finding is
raised only when the classical baseline was delivered and a larger size was
explicitly refused. A baseline that never arrives yields no finding.
"""

from __future__ import annotations

from garimoto.config import Config
from garimoto.sim import SimHarness
from garimoto.sim.profiles import default_profile
from garimoto.agent.core import Agent


def _run(profile):
    cfg = Config.example()
    cfg.safety.bench_confirmed = True
    cfg.budget.probe_timeout_sec = 0.05
    sim = SimHarness(tx_id=cfg.target.tx_id, rx_id=cfg.target.rx_id, profile=profile)
    try:
        res = Agent(cfg, sim.tester_link, can_bus=sim.can_bus).run()
    finally:
        sim.close()
    return res


def _pqc_finding(res):
    return [f for f in res.exploration.findings
            if "post-quantum signature sizes" in f.title]


def test_legacy_ecu_flags_the_gap():
    p = default_profile()
    p.max_isotp_rx = 512  # classic ECDSA-sized buffer
    res = _run(p)
    finds = _pqc_finding(res)
    assert len(finds) == 1
    assert finds[0].severity == "info"
    assert finds[0].evidence_ids  # evidence-backed


def test_pqc_ready_ecu_raises_nothing():
    res = _run(default_profile())  # no receive limit
    assert _pqc_finding(res) == []


def test_classic_only_rejects_mldsa87_only():
    p = default_profile()
    p.max_isotp_rx = 4095
    p.isotp_extended = False
    res = _run(p)
    finds = _pqc_finding(res)
    assert len(finds) == 1
    # ML-DSA-87 is named, ML-DSA-65 is not (it fits under 4095).
    assert "ML-DSA-87" in finds[0].detail
    assert "ML-DSA-65" not in finds[0].detail


def test_baseline_failure_makes_no_size_finding():
    p = default_profile()
    p.max_isotp_rx = 32  # even the 64-byte baseline cannot arrive
    res = _run(p)
    assert _pqc_finding(res) == []


def test_rows_record_both_lengths_code_and_format():
    p = default_profile()
    p.max_isotp_rx = 4095
    p.isotp_extended = False
    res = _run(p)
    ex = res.exploration.extras["pqc_readiness"]
    assert ex["verification"] == "not_assessed"
    by = {r["profile"]: r for r in ex["rows"]}
    assert by["ML-DSA-65"]["signature_bytes"] == 3309
    assert by["ML-DSA-65"]["message_bytes"] == 3311
    assert by["ML-DSA-87"]["length_format"] == "extended"
    assert by["ECDSA P-256"]["response_code"] is not None  # NRC captured


def test_unsupported_auth_flow_noted():
    # default profile lists 0x29 but does not implement it: NRC service-not-supported.
    res = _run(default_profile())
    assert res.exploration.extras["pqc_readiness"].get("auth_flow") == "unsupported"


def test_local_limit_on_sender_error():
    from garimoto.protocol.uds import UdsClient

    class _BrokenLink:
        def request(self, payload, timeout=2.0):
            raise ValueError("sender could not encode")
        def send_only(self, payload):  # pragma: no cover
            pass
        def recv_payload(self, timeout=2.0):  # pragma: no cover
            return b""
        def close(self):  # pragma: no cover
            pass

    uds = UdsClient(_BrokenLink(), timeout=0.2, probe_timeout=0.05)
    res = uds.classify_send(bytes([0x29, 0x01, 0x00]))
    assert res["transport"] == "local_limit"
