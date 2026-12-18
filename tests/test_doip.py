"""DoIP vehicle discovery: message encode/decode."""

from __future__ import annotations

import struct

import pytest

from garimoto.transport.doip import (
    build_vehicle_id_request,
    parse_doip_header,
    parse_vehicle_announcement,
    build_vehicle_announcement,
    PT_VEHICLE_ID_REQUEST,
    PT_VEHICLE_ANNOUNCEMENT,
)


def test_vehicle_id_request_header():
    raw = build_vehicle_id_request()
    ptype, payload = parse_doip_header(raw)
    assert ptype == PT_VEHICLE_ID_REQUEST
    assert payload == b""


def test_announcement_round_trip():
    raw = build_vehicle_announcement(
        vin="WVWZZZ1KZAW000001",
        logical_address=0x0E80,
        eid=bytes.fromhex("001122334455"),
        gid=bytes.fromhex("AABBCCDDEEFF"),
        further_action=0x00,
    )
    ptype, payload = parse_doip_header(raw)
    assert ptype == PT_VEHICLE_ANNOUNCEMENT
    info = parse_vehicle_announcement(payload)
    assert info["vin"] == "WVWZZZ1KZAW000001"
    assert info["logical_address"] == 0x0E80
    assert info["eid"] == "001122334455"
    assert info["gid"] == "aabbccddeeff"
    assert info["further_action_required"] == 0x00


def test_header_rejects_bad_inverse():
    raw = build_vehicle_id_request()
    bad = bytes([raw[0], raw[1] ^ 0xFF]) + raw[2:]  # corrupt the inverse byte
    with pytest.raises(ValueError):
        parse_doip_header(bad)


def test_header_rejects_short_datagram():
    with pytest.raises(ValueError):
        parse_doip_header(b"\x02\xfd\x00")


def test_announcement_rejects_short_payload():
    with pytest.raises(ValueError):
        parse_vehicle_announcement(b"\x00" * 10)


def test_announcement_with_sync_byte():
    base = build_vehicle_announcement(vin="ABC", logical_address=0x1000)
    _, payload = parse_doip_header(base)
    payload_with_sync = payload + bytes([0x00])
    info = parse_vehicle_announcement(payload_with_sync)
    assert info["vin_gid_sync_status"] == 0x00
