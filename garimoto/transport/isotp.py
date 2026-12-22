"""ISO-TP (ISO 15765-2) over a CanBus.

Carries diagnostic payloads longer than one CAN frame by splitting them into a
First Frame plus Consecutive Frames, with Flow Control from the receiver. Also
handles the Single Frame case for short payloads. Classic 8-byte CAN and the
CAN-FD single-frame escape are both handled.

PCI types (high nibble of byte 0):
  0x0 Single Frame      low nibble = length (escape: 0, real length in next byte)
  0x1 First Frame       12-bit length across bytes 0..1 (escape: 32-bit in 2..5)
  0x2 Consecutive Frame low nibble = sequence number, wraps 0..15
  0x3 Flow Control      low nibble = flow status; byte1 = block size; byte2 = STmin
"""

from __future__ import annotations

import time

from .base import CanBus, CanFrame, DiagLink, TransportTimeout, TransportOverflow

# Flow status values
FS_CONTINUE = 0x0
FS_WAIT = 0x1
FS_OVERFLOW = 0x2

PAD_BYTE = 0x00


def _stmin_to_seconds(stmin: int) -> float:
    """Decode an STmin byte per ISO 15765-2."""
    if stmin <= 0x7F:
        return stmin / 1000.0  # 0..127 ms
    if 0xF1 <= stmin <= 0xF9:
        return (stmin - 0xF0) / 10000.0  # 100..900 us
    return 0.0


class IsoTpLink(DiagLink):
    """A diagnostic link that speaks ISO-TP on one CanBus.

    tx_id is the arbitration id this side sends on. rx_id is the id it listens
    for. The far side (an ECU or the sim) uses the mirror of these.
    """

    def __init__(
        self,
        bus: CanBus,
        tx_id: int,
        rx_id: int,
        *,
        is_fd: bool = False,
        is_extended_id: bool = False,
        pad: bool = True,
        block_size: int = 0,
        stmin: int = 0,
        honor_stmin: bool = True,
        max_rx_len: int | None = None,
        support_extended: bool = True,
    ) -> None:
        self.bus = bus
        self.tx_id = tx_id
        self.rx_id = rx_id
        self.is_fd = is_fd
        self.is_extended_id = is_extended_id
        self.pad = pad
        self.rx_block_size = block_size  # what we advertise when we receive
        self.rx_stmin = stmin
        self.honor_stmin = honor_stmin
        self.frame_cap = 64 if is_fd else 8
        # Receiver model: the largest message this side will reassemble, and
        # whether it understands the 32-bit extended-length first frame.
        self.max_rx_len = max_rx_len
        self.support_extended = support_extended

    # ---------- frame helpers ----------

    def _mkframe(self, data: bytes) -> CanFrame:
        if self.pad and len(data) < self.frame_cap:
            if self.frame_cap == 8 or len(data) <= 8:
                data = data + bytes([PAD_BYTE] * (min(8, self.frame_cap) - len(data)))
        return CanFrame(
            arb_id=self.tx_id,
            data=data,
            is_fd=self.is_fd,
            is_extended_id=self.is_extended_id,
        )

    def _send(self, data: bytes) -> None:
        self.bus.send(self._mkframe(data))

    def _recv_matching(self, timeout: float) -> CanFrame:
        """Receive the next frame on rx_id, discarding frames for other ids."""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportTimeout("no ISO-TP frame received")
            frame = self.bus.recv(timeout=remaining)
            if frame is None:
                raise TransportTimeout("no ISO-TP frame received")
            if frame.arb_id == self.rx_id:
                return frame

    # ---------- sending a payload ----------

    def send_payload(self, payload: bytes, timeout: float = 2.0) -> None:
        n = len(payload)
        # Single frame fits if length nibble (<=7 classic) holds.
        sf_max = 7 if not self.is_fd else self.frame_cap - 2
        if n <= 7:
            self._send(bytes([0x00 | n]) + payload)
            return
        if self.is_fd and n <= sf_max:
            # CAN-FD single frame escape: byte0 high nibble 0, low nibble 0, len in byte1
            self._send(bytes([0x00, n]) + payload)
            return
        self._send_multi(payload, timeout)

    def _send_multi(self, payload: bytes, timeout: float) -> None:
        n = len(payload)
        # First Frame: 12-bit length if it fits, else 32-bit escape.
        if n <= 0xFFF:
            ff = bytes([0x10 | ((n >> 8) & 0x0F), n & 0xFF]) + payload[:6]
            offset = 6
        else:
            ff = bytes([0x10, 0x00]) + n.to_bytes(4, "big") + payload[:self.frame_cap - 6]
            offset = self.frame_cap - 6
        self._send(ff)

        seq = 1
        while offset < n:
            fc = self._await_flow_control(timeout)
            if fc == FS_OVERFLOW:
                raise TransportOverflow("receiver reported overflow")
            # fc tuple is (block_size, stmin)
            block_size, stmin = self._fc_params
            sep = _stmin_to_seconds(stmin) if self.honor_stmin else 0.0
            sent_in_block = 0
            while offset < n:
                chunk = payload[offset:offset + (self.frame_cap - 1)]
                self._send(bytes([0x20 | (seq & 0x0F)]) + chunk)
                offset += len(chunk)
                seq = (seq + 1) & 0x0F
                sent_in_block += 1
                if sep:
                    time.sleep(sep)
                if block_size and sent_in_block >= block_size and offset < n:
                    break  # wait for next flow control

    _fc_params: tuple[int, int] = (0, 0)

    def _await_flow_control(self, timeout: float) -> int:
        while True:
            frame = self._recv_matching(timeout)
            if not frame.data:
                continue
            if (frame.data[0] & 0xF0) == 0x30:
                fs = frame.data[0] & 0x0F
                bs = frame.data[1] if len(frame.data) > 1 else 0
                st = frame.data[2] if len(frame.data) > 2 else 0
                self._fc_params = (bs, st)
                if fs == FS_WAIT:
                    continue
                return fs
            # Ignore non-FC frames while waiting for flow control.

    # ---------- receiving a payload ----------

    def recv_payload(self, timeout: float = 2.0) -> bytes:
        frame = self._recv_matching(timeout)
        if not frame.data:
            raise TransportTimeout("empty frame")
        pci = frame.data[0] & 0xF0

        if pci == 0x00:
            length = frame.data[0] & 0x0F
            if length == 0:  # FD escape
                length = frame.data[1]
                return bytes(frame.data[2:2 + length])
            return bytes(frame.data[1:1 + length])

        if pci == 0x10:
            return self._recv_multi(frame, timeout)

        # A lone consecutive or flow-control frame is not a valid start.
        raise TransportTimeout(f"unexpected PCI 0x{frame.data[0]:02X} at payload start")

    def _recv_multi(self, ff: CanFrame, timeout: float) -> bytes:
        hdr = ((ff.data[0] & 0x0F) << 8) | ff.data[1]
        extended_used = (hdr == 0)
        if extended_used:  # 32-bit escape
            length = int.from_bytes(ff.data[2:6], "big")
            data = bytearray(ff.data[6:])
        else:
            length = hdr
            data = bytearray(ff.data[2:])
        data = data[:length]

        # Receiver capacity model: refuse an oversize message, or an extended-
        # length frame this receiver does not support, with a real flow-control
        # overflow. The sender then sees size_rejected, not silence.
        over_cap = self.max_rx_len is not None and length > self.max_rx_len
        no_ext = extended_used and not self.support_extended
        if over_cap or no_ext:
            self.bus.send(self._mkframe(bytes([0x30 | FS_OVERFLOW, 0, 0])))
            raise TransportOverflow(f"receive length {length} over capacity")

        # Send flow control: clear to send.
        fc = bytes([0x30 | FS_CONTINUE, self.rx_block_size & 0xFF, self.rx_stmin & 0xFF])
        self.bus.send(self._mkframe(fc))

        expected_seq = 1
        received_in_block = 0
        while len(data) < length:
            frame = self._recv_matching(timeout)
            if (frame.data[0] & 0xF0) != 0x20:
                raise TransportTimeout("expected consecutive frame")
            seq = frame.data[0] & 0x0F
            if seq != expected_seq:
                raise TransportTimeout(
                    f"consecutive frame out of order: got {seq}, want {expected_seq}"
                )
            data.extend(frame.data[1:])
            expected_seq = (expected_seq + 1) & 0x0F
            received_in_block += 1
            if (
                self.rx_block_size
                and received_in_block >= self.rx_block_size
                and len(data) < length
            ):
                self.bus.send(self._mkframe(fc))
                received_in_block = 0
        return bytes(data[:length])

    # ---------- DiagLink surface ----------

    def request(self, payload: bytes, timeout: float = 2.0) -> bytes:
        self.send_payload(payload, timeout=timeout)
        return self.recv_payload(timeout=timeout)

    def send_only(self, payload: bytes) -> None:
        self.send_payload(payload)

    def close(self) -> None:
        self.bus.close()
