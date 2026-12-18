"""ISO-TP framing: single frame, multi-frame, flow control, ordering."""

from __future__ import annotations

import threading

from garimoto.transport.virtual import VirtualBus
from garimoto.transport.isotp import IsoTpLink


def _echo_responder(link: IsoTpLink, stop: threading.Event, transform):
    while not stop.is_set():
        try:
            payload = link.recv_payload(timeout=0.2)
        except Exception:
            continue
        link.send_payload(transform(payload))


def _pair(bs=0, stmin=0):
    bus = VirtualBus()
    a = IsoTpLink(bus.port("a"), tx_id=0x7E0, rx_id=0x7E8, block_size=bs, stmin=stmin)
    b = IsoTpLink(bus.port("b"), tx_id=0x7E8, rx_id=0x7E0, block_size=bs, stmin=stmin)
    return bus, a, b


def test_single_frame_round_trip():
    bus, a, b = _pair()
    stop = threading.Event()
    t = threading.Thread(target=_echo_responder, args=(b, stop, lambda p: p[::-1]), daemon=True)
    t.start()
    try:
        resp = a.request(b"\x01\x02\x03")
        assert resp == b"\x03\x02\x01"
    finally:
        stop.set()


def test_multi_frame_payload():
    bus, a, b = _pair()
    stop = threading.Event()
    # Echo back the same long payload.
    t = threading.Thread(target=_echo_responder, args=(b, stop, lambda p: p), daemon=True)
    t.start()
    try:
        payload = bytes(range(60))  # needs first frame + consecutive frames
        resp = a.request(payload, timeout=3.0)
        assert resp == payload
    finally:
        stop.set()


def test_multi_frame_with_block_size():
    # Receiver advertises block size 2, forcing extra flow-control rounds.
    bus, a, b = _pair(bs=2, stmin=0)
    stop = threading.Event()
    t = threading.Thread(target=_echo_responder, args=(b, stop, lambda p: p), daemon=True)
    t.start()
    try:
        payload = bytes((i * 7) & 0xFF for i in range(200))
        resp = a.request(payload, timeout=4.0)
        assert resp == payload
    finally:
        stop.set()


def test_exact_seven_bytes_is_single_frame():
    bus, a, b = _pair()
    stop = threading.Event()
    t = threading.Thread(target=_echo_responder, args=(b, stop, lambda p: p), daemon=True)
    t.start()
    try:
        payload = b"\xAA" * 7
        assert a.request(payload) == payload
    finally:
        stop.set()


def test_eight_bytes_crosses_to_multi_frame():
    bus, a, b = _pair()
    stop = threading.Event()
    t = threading.Thread(target=_echo_responder, args=(b, stop, lambda p: p), daemon=True)
    t.start()
    try:
        payload = b"\xBB" * 8
        assert a.request(payload, timeout=2.0) == payload
    finally:
        stop.set()
