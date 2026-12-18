"""UDS client against the virtual ECU."""

from __future__ import annotations

import pytest

from garimoto.sim import SimHarness
from garimoto.protocol import (
    UdsClient,
    NegativeResponse,
    SESSION_EXTENDED,
    SESSION_DEFAULT,
)


@pytest.fixture
def sim():
    s = SimHarness()
    yield s
    s.close()


def test_read_vin_default_session(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    vin = uds.read_data_by_id(0xF190)
    assert vin == b"WVWZZZ1KZAW000001"


def test_read_locked_did_denied_in_default(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    with pytest.raises(NegativeResponse) as exc:
        uds.read_data_by_id(0xF18C)  # readable only in extended
    assert exc.value.nrc == 0x33  # securityAccessDenied


def test_session_change_then_read(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    uds.diagnostic_session_control(SESSION_EXTENDED)
    sn = uds.read_data_by_id(0xF18C)
    assert sn == b"ECU-SN-0007"


def test_unknown_did_out_of_range(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    with pytest.raises(NegativeResponse) as exc:
        uds.read_data_by_id(0x9999)
    assert exc.value.nrc == 0x31  # requestOutOfRange


def test_security_access_wrong_key(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    uds.diagnostic_session_control(SESSION_EXTENDED)
    seed = uds.security_access_request_seed(0x01)
    assert seed
    with pytest.raises(NegativeResponse) as exc:
        uds.security_access_send_key(0x01, b"\x00\x00\x00\x00")
    assert exc.value.nrc == 0x35  # invalidKey


def test_security_access_correct_key(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    uds.diagnostic_session_control(SESSION_EXTENDED)
    seed = uds.security_access_request_seed(0x01)
    key = bytes(b ^ 0x55 for b in seed)  # the sim's weak xor55
    resp = uds.security_access_send_key(0x01, key)
    assert resp.raw[0] == 0x67


def test_proprietary_level_never_unlocks(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    uds.diagnostic_session_control(0x02)  # programming session for level 0x03
    seed = uds.security_access_request_seed(0x03)
    assert seed
    with pytest.raises(NegativeResponse):
        uds.security_access_send_key(0x03, bytes(len(seed)))


def test_tester_present_suppressed_no_response(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    # Suppressed positive response: should not raise and not hang.
    uds.tester_present(suppress=True)


def test_read_dtc(sim):
    uds = UdsClient(sim.tester_link, timeout=1.0)
    resp = uds.read_dtc()
    assert resp.raw[0] == 0x59
