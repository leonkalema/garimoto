"""NRC decoder."""

from __future__ import annotations

from garimoto.protocol.nrc import nrc_name


def test_known_codes():
    assert nrc_name(0x33) == "securityAccessDenied"
    assert nrc_name(0x35) == "invalidKey"
    assert nrc_name(0x11) == "serviceNotSupported"
    assert nrc_name(0x78) == "requestCorrectlyReceivedResponsePending"


def test_unknown_code_labelled():
    assert "0x" in nrc_name(0xAB)


def test_reserved_secured_range():
    # A code in the secured-data reserved range that is not explicitly named.
    name = nrc_name(0x40)
    assert "0x40" in name
