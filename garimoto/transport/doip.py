"""DoIP (ISO 13400) backend. Diagnostics over IP for modern gateways.

A minimal DoIP client that implements the parts a UDS session needs: TCP connect,
routing activation, and diagnostic message send/receive. It presents the same
DiagLink surface as ISO-TP, so the UDS client does not change.

This talks raw TCP sockets from the standard library, so it has no third-party
dependency. It is still not exercised by the test suite, because it needs a real
DoIP gateway. Validate it on your bench.
"""

from __future__ import annotations

import socket
import struct

from .base import DiagLink, TransportError, TransportTimeout

DOIP_PORT = 13400
PROTOCOL_VERSION = 0x02

# Payload type codes
PT_VEHICLE_ID_REQUEST = 0x0001
PT_VEHICLE_ID_REQUEST_EID = 0x0002
PT_VEHICLE_ID_REQUEST_VIN = 0x0003
PT_VEHICLE_ANNOUNCEMENT = 0x0004  # also the vehicle identification response
PT_ROUTING_ACTIVATION_REQ = 0x0005
PT_ROUTING_ACTIVATION_RESP = 0x0006
PT_DIAG_MESSAGE = 0x8001
PT_DIAG_MESSAGE_ACK = 0x8002
PT_DIAG_MESSAGE_NACK = 0x8003

DISCOVERY_PORT = 13400


def _header(payload_type: int, payload: bytes) -> bytes:
    inv = (~PROTOCOL_VERSION) & 0xFF
    return struct.pack(">BBHI", PROTOCOL_VERSION, inv, payload_type, len(payload)) + payload


def build_vehicle_id_request() -> bytes:
    """A DoIP vehicle identification request (broadcast to find ECUs/gateways)."""
    return _header(PT_VEHICLE_ID_REQUEST, b"")


def parse_doip_header(raw: bytes) -> tuple[int, bytes]:
    """Split a DoIP datagram into (payload_type, payload). Validates the header."""
    if len(raw) < 8:
        raise ValueError("DoIP datagram too short")
    version, inv, ptype, plen = struct.unpack(">BBHI", raw[:8])
    if (version ^ 0xFF) & 0xFF != inv:
        raise ValueError("DoIP header version/inverse mismatch")
    payload = raw[8:8 + plen]
    if len(payload) < plen:
        raise ValueError("DoIP payload shorter than declared length")
    return ptype, payload


def parse_vehicle_announcement(payload: bytes) -> dict:
    """Decode a vehicle announcement / identification response payload.

    Layout (ISO 13400-2): VIN(17) LogicalAddress(2) EID(6) GID(6)
    FurtherActionRequired(1) and an optional VIN/GID sync status(1).
    """
    if len(payload) < 32:
        raise ValueError(f"announcement payload too short ({len(payload)})")
    vin = payload[0:17]
    logical_address = int.from_bytes(payload[17:19], "big")
    eid = payload[19:25]
    gid = payload[25:31]
    further_action = payload[31]
    result = {
        "vin": vin.decode("latin-1").rstrip("\x00 "),
        "logical_address": logical_address,
        "eid": eid.hex(),
        "gid": gid.hex(),
        "further_action_required": further_action,
    }
    if len(payload) >= 33:
        result["vin_gid_sync_status"] = payload[32]
    return result


def build_vehicle_announcement(
    vin: str,
    logical_address: int,
    eid: bytes = b"\x00" * 6,
    gid: bytes = b"\x00" * 6,
    further_action: int = 0x00,
) -> bytes:
    """Build an announcement payload. Used by tests and a local responder."""
    vin_bytes = vin.encode("latin-1")[:17].ljust(17, b"\x00")
    payload = (
        vin_bytes
        + logical_address.to_bytes(2, "big")
        + eid[:6].ljust(6, b"\x00")
        + gid[:6].ljust(6, b"\x00")
        + bytes([further_action])
    )
    return _header(PT_VEHICLE_ANNOUNCEMENT, payload)


def discover_vehicles(timeout: float = 3.0, host: str = "255.255.255.255") -> list[dict]:  # pragma: no cover - needs network
    """Broadcast a vehicle identification request and collect announcements.

    Needs a real network and a DoIP-capable gateway. Not exercised by the test
    suite. Validate on your bench.
    """
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(timeout)
    found: list[dict] = []
    try:
        sock.sendto(build_vehicle_id_request(), (host, DISCOVERY_PORT))
        while True:
            try:
                raw, _addr = sock.recvfrom(4096)
            except socket.timeout:
                break
            try:
                ptype, payload = parse_doip_header(raw)
                if ptype == PT_VEHICLE_ANNOUNCEMENT:
                    found.append(parse_vehicle_announcement(payload))
            except ValueError:
                continue
    finally:
        sock.close()
    return found


class DoIPLink(DiagLink):
    """A DiagLink over DoIP TCP."""

    def __init__(
        self,
        host: str,
        source_address: int = 0x0E00,
        target_address: int = 0x0E80,
        port: int = DOIP_PORT,
        connect_timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.source = source_address
        self.target = target_address
        self._sock = socket.create_connection((host, port), timeout=connect_timeout)
        self._activate_routing()

    def _send_doip(self, payload_type: int, payload: bytes) -> None:  # pragma: no cover - needs gateway
        self._sock.sendall(_header(payload_type, payload))

    def _recv_doip(self, timeout: float) -> tuple[int, bytes]:  # pragma: no cover - needs gateway
        self._sock.settimeout(timeout)
        head = self._recv_exact(8)
        _, _, ptype, plen = struct.unpack(">BBHI", head)
        payload = self._recv_exact(plen) if plen else b""
        return ptype, payload

    def _recv_exact(self, n: int) -> bytes:  # pragma: no cover - needs gateway
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise TransportError("DoIP connection closed")
            buf.extend(chunk)
        return bytes(buf)

    def _activate_routing(self) -> None:  # pragma: no cover - needs gateway
        payload = struct.pack(">HBI", self.source, 0x00, 0x00000000)
        self._send_doip(PT_ROUTING_ACTIVATION_REQ, payload)
        ptype, resp = self._recv_doip(5.0)
        if ptype != PT_ROUTING_ACTIVATION_RESP:
            raise TransportError(f"unexpected DoIP response type 0x{ptype:04X}")
        code = resp[4] if len(resp) > 4 else 0xFF
        if code not in (0x10, 0x11):  # 0x10 success, 0x11 success with confirmation
            raise TransportError(f"routing activation refused, code 0x{code:02X}")

    def request(self, payload: bytes, timeout: float = 2.0) -> bytes:  # pragma: no cover - needs gateway
        self.send_only(payload)
        while True:
            ptype, resp = self._recv_doip(timeout)
            if ptype == PT_DIAG_MESSAGE:
                return bytes(resp[4:])  # strip source+target addresses
            if ptype == PT_DIAG_MESSAGE_NACK:
                raise TransportError("DoIP diagnostic message NACK")
            if ptype == PT_DIAG_MESSAGE_ACK:
                continue  # positive ack, keep waiting for the real response

    def send_only(self, payload: bytes) -> None:  # pragma: no cover - needs gateway
        msg = struct.pack(">HH", self.source, self.target) + payload
        self._send_doip(PT_DIAG_MESSAGE, msg)

    def close(self) -> None:  # pragma: no cover - needs gateway
        try:
            self._sock.close()
        except Exception:
            pass
