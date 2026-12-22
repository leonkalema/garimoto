"""Virtual ECU.

A thread that listens on one port of a VirtualBus and answers UDS requests
according to an EcuProfile. It tracks session and security state, enforces the
profile's rules, and returns proper positive or negative responses. This is the
target the agent and the whole test suite run against.
"""

from __future__ import annotations

import threading

from ..transport.base import CanBus
from ..transport.isotp import IsoTpLink
from ..protocol import uds
from .profiles import (EcuProfile, default_profile, key_for_seed,
                       FW_SKTV_MARKER, FW_SKTV_ADDR, FW_SKTV_SEED)


class VirtualEcu:
    def __init__(
        self,
        bus: CanBus,
        *,
        tx_id: int = 0x7E8,
        rx_id: int = 0x7E0,
        profile: EcuProfile | None = None,
    ) -> None:
        # The ECU sends on tx_id (the tester's rx) and listens on rx_id.
        self.profile = profile or default_profile()
        self.link = IsoTpLink(bus, tx_id=tx_id, rx_id=rx_id,
                              max_rx_len=self.profile.max_isotp_rx,
                              support_extended=self.profile.isotp_extended)
        self.session = uds.SESSION_DEFAULT
        self.unlocked_levels: set[int] = set()
        self._pending_seed: dict[int, bytes] = {}
        self._running = False
        self._thread: threading.Thread | None = None
        self.reset_count = 0
        self._crashed = False
        self._download_active = False
        self._xfer_buf = bytearray()
        self._sec_fail: dict = {}      # failed key attempts per level
        self._sec_locked: set = set()  # levels locked out until reset

    # ---------- lifecycle ----------

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="VirtualEcu", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while self._running:
            try:
                payload = self.link.recv_payload(timeout=0.2)
            except Exception:
                continue
            if not payload:
                continue
            response = self.handle(payload)
            if response is not None:
                self.link.send_payload(response)

    # ---------- request handling ----------

    def _neg(self, service: int, nrc: int) -> bytes:
        return bytes([uds.NEGATIVE_RESPONSE, service, nrc])

    def handle(self, payload: bytes) -> bytes | None:
        # Once crashed, the ECU answers nothing, like a hung or bus-off node.
        if self._crashed:
            return None
        trigger = self.profile.crash_trigger
        if trigger and payload.startswith(trigger):
            self._crashed = True
            return None
        sid = payload[0]
        if sid not in self.profile.supported_services and sid != uds.SID_TESTER_PRESENT:
            return self._neg(sid, 0x11)  # serviceNotSupported

        handler = {
            uds.SID_DIAGNOSTIC_SESSION_CONTROL: self._h_session,
            uds.SID_ECU_RESET: self._h_reset,
            uds.SID_SECURITY_ACCESS: self._h_security,
            uds.SID_AUTHENTICATION: self._h_authentication,
            uds.SID_READ_DATA_BY_ID: self._h_read_did,
            uds.SID_READ_MEMORY_BY_ADDRESS: self._h_read_memory,
            uds.SID_WRITE_DATA_BY_ID: self._h_write_did,
            uds.SID_IO_CONTROL: self._h_io_control,
            uds.SID_COMMUNICATION_CONTROL: self._h_comm_control,
            uds.SID_ROUTINE_CONTROL: self._h_routine,
            uds.SID_REQUEST_DOWNLOAD: self._h_request_download,
            uds.SID_REQUEST_UPLOAD: self._h_request_download,
            uds.SID_TRANSFER_DATA: self._h_transfer_data,
            uds.SID_REQUEST_TRANSFER_EXIT: self._h_transfer_exit,
            uds.SID_READ_DTC: self._h_read_dtc,
            uds.SID_CLEAR_DTC: self._h_clear_dtc,
            uds.SID_TESTER_PRESENT: self._h_tester_present,
        }.get(sid)
        if handler is None:
            return self._neg(sid, 0x11)
        return handler(payload)

    def _h_session(self, p: bytes) -> bytes:
        if len(p) < 2:
            return self._neg(p[0], 0x13)
        requested = p[1] & 0x7F
        if requested not in self.profile.sessions:
            return self._neg(p[0], 0x12)  # subFunctionNotSupported
        self.session = requested
        # Changing session drops security.
        self.unlocked_levels.clear()
        # Positive: echo session + two 2-byte timing params (P2, P2*).
        return bytes([0x50, requested, 0x00, 0x32, 0x01, 0xF4])

    def _h_reset(self, p: bytes) -> bytes:
        self.reset_count += 1
        self._sec_fail.clear()
        self._sec_locked.clear()
        self.session = uds.SESSION_DEFAULT
        self.unlocked_levels.clear()
        return bytes([0x51, p[1] if len(p) > 1 else 0x01])

    def _h_tester_present(self, p: bytes) -> bytes | None:
        sub = p[1] if len(p) > 1 else 0x00
        if sub & 0x80:
            return None  # suppressed positive response
        return bytes([0x7E, sub & 0x7F])

    def _h_security(self, p: bytes) -> bytes:
        if len(p) < 2:
            return self._neg(p[0], 0x13)
        sub = p[1]
        is_seed_request = (sub % 2) == 1
        level = sub if is_seed_request else sub - 1
        slot = next((s for s in self.profile.security if s.level == level), None)
        if slot is None:
            return self._neg(p[0], 0x12)
        if self.session != slot.required_session:
            return self._neg(p[0], 0x7F)  # serviceNotSupportedInActiveSession

        if is_seed_request:
            if level in self._sec_locked:
                return self._neg(p[0], 0x37)  # requiredTimeDelayNotExpired
            if level in self.unlocked_levels:
                # Already unlocked: seed of zeros.
                return bytes([0x67, sub]) + bytes(len(slot.seed))
            self._pending_seed[level] = slot.seed
            return bytes([0x67, sub]) + slot.seed

        # Key submission.
        if level in self._sec_locked:
            return self._neg(p[0], 0x37)  # requiredTimeDelayNotExpired
        seed = self._pending_seed.get(level)
        if seed is None:
            return self._neg(p[0], 0x24)  # requestSequenceError
        supplied = bytes(p[2:])
        expected = key_for_seed(slot.algorithm, seed)
        if expected is not None and supplied == expected:
            self.unlocked_levels.add(level)
            self._pending_seed.pop(level, None)
            self._sec_fail[level] = 0
            return bytes([0x67, sub])
        # Wrong key (or a slot the sim never unlocks): count it toward lockout.
        self._sec_fail[level] = self._sec_fail.get(level, 0) + 1
        maxa = self.profile.secaccess_max_attempts
        if maxa is not None and self._sec_fail[level] >= maxa:
            self._sec_locked.add(level)
            return self._neg(p[0], 0x36)  # exceedNumberOfAttempts
        return self._neg(p[0], 0x35)  # invalidKey

    def _h_authentication(self, p: bytes) -> bytes:
        if not self.profile.auth_service_present:
            return self._neg(p[0], 0x11)  # serviceNotSupported
        if len(p) < 2:
            return self._neg(p[0], 0x13)
        sub = p[1]
        if sub == 0x00:  # deAuthenticate
            return bytes([0x69, 0x00, 0x10])  # deAuthentication successful
        if sub in (0x01, 0x02):  # verifyCertificate uni/bidirectional
            # No valid certificate supplied by a prober: not accepted.
            return self._neg(p[0], 0x22)  # conditionsNotCorrect
        return self._neg(p[0], 0x12)  # subFunctionNotSupported

    def _h_read_did(self, p: bytes) -> bytes:
        if len(p) < 3:
            return self._neg(p[0], 0x13)
        did = (p[1] << 8) | p[2]
        entry = self.profile.dids.get(did)
        if entry is None:
            return self._neg(p[0], 0x31)  # requestOutOfRange
        if self.session not in entry.readable_in:
            return self._neg(p[0], 0x33)  # securityAccessDenied
        return bytes([0x62, p[1], p[2]]) + entry.value

    def _h_write_did(self, p: bytes) -> bytes:
        if len(p) < 3:
            return self._neg(p[0], 0x13)
        did = (p[1] << 8) | p[2]
        value = bytes(p[3:])
        entry = self.profile.dids.get(did)
        if entry is None:
            return self._neg(p[0], 0x31)
        if self.session not in entry.writable_in:
            return self._neg(p[0], 0x33)
        if entry.write_requires_security and not self.unlocked_levels:
            return self._neg(p[0], 0x33)
        entry.value = value
        return bytes([0x6E, p[1], p[2]])

    def _h_io_control(self, p: bytes) -> bytes:
        # [0x2F, did_hi, did_lo, controlParam, state...]
        if len(p) < 4:
            return self._neg(p[0], 0x13)
        did = (p[1] << 8) | p[2]
        if did not in self.profile.io_dids:
            return self._neg(p[0], 0x31)  # requestOutOfRange
        if self.session == 0x01:
            return self._neg(p[0], 0x7F)  # needs a non-default session
        requires_sec = self.profile.io_dids[did]
        if requires_sec and not self.unlocked_levels:
            return self._neg(p[0], 0x33)  # securityAccessDenied
        # Positive: echo DID and control parameter.
        return bytes([0x6F, p[1], p[2], p[3]])

    def _h_comm_control(self, p: bytes) -> bytes:
        # [0x28, controlType, communicationType]
        if len(p) < 3:
            return self._neg(p[0], 0x13)
        if self.session == 0x01:
            return self._neg(p[0], 0x7F)
        if self.profile.comm_control_requires_security and not self.unlocked_levels:
            return self._neg(p[0], 0x33)
        return bytes([0x68, p[1]])

    def _h_routine(self, p: bytes) -> bytes:
        if len(p) < 4:
            return self._neg(p[0], 0x13)
        sub = p[1]
        rid = (p[2] << 8) | p[3]
        entry = self.profile.routines.get(rid)
        if entry is None:
            return self._neg(p[0], 0x31)
        if self.session != entry.required_session:
            return self._neg(p[0], 0x7F)
        if entry.requires_security and not self.unlocked_levels:
            return self._neg(p[0], 0x33)
        return bytes([0x71, sub, p[2], p[3]])

    def _h_read_memory(self, p: bytes) -> bytes:
        if len(p) < 2:
            return self._neg(p[0], 0x13)
        fmt = p[1]
        addr_bytes = fmt & 0x0F
        size_bytes = (fmt >> 4) & 0x0F
        if addr_bytes == 0 or size_bytes == 0 or len(p) < 2 + addr_bytes + size_bytes:
            return self._neg(p[0], 0x13)
        address = int.from_bytes(p[2:2 + addr_bytes], "big")
        size = int.from_bytes(p[2 + addr_bytes:2 + addr_bytes + size_bytes], "big")
        if not self.profile.memory_readable_unauthenticated and not self.unlocked_levels:
            return self._neg(p[0], 0x33)  # securityAccessDenied
        # A seed-key test vector left in firmware. A real weak ECU leaks the
        # algorithm this way. Only present when a security slot exists.
        if address == FW_SKTV_ADDR and self.profile.security:
            k0 = key_for_seed(self.profile.security[0].algorithm, FW_SKTV_SEED)
            if k0 is not None:
                return bytes([0x63]) + FW_SKTV_MARKER + FW_SKTV_SEED + k0
        size = min(size, 32)  # sim caps the read
        # Deterministic pseudo-memory so a read is reproducible.
        data = bytes(((address + i) * 7) & 0xFF for i in range(size))
        return bytes([0x63]) + data

    def _h_request_download(self, p: bytes) -> bytes:
        # Flashing lives in the programming session.
        if self.session != 0x02:
            return self._neg(p[0], 0x7F)  # serviceNotSupportedInActiveSession
        if self.profile.flash_requires_security and not self.unlocked_levels:
            return self._neg(p[0], 0x33)  # securityAccessDenied
        # Start a fresh transfer buffer for a download.
        if p[0] == uds.SID_REQUEST_DOWNLOAD:
            self._download_active = True
            self._xfer_buf = bytearray()
        # Positive RequestDownload/Upload: lengthFormatId + maxNumberOfBlockLength.
        return bytes([p[0] + 0x40, 0x20, 0x01, 0x00])

    def _h_transfer_data(self, p: bytes) -> bytes:
        if self.session != 0x02:
            return self._neg(p[0], 0x7F)
        if not self._download_active:
            return self._neg(p[0], 0x24)  # requestSequenceError
        seq = p[1] if len(p) > 1 else 0
        self._xfer_buf.extend(p[2:])
        return bytes([0x76, seq])

    def _h_transfer_exit(self, p: bytes) -> bytes:
        if self.session != 0x02:
            return self._neg(p[0], 0x7F)
        if not self._download_active:
            return self._neg(p[0], 0x24)  # requestSequenceError
        img = bytes(self._xfer_buf)
        self._download_active = False
        # Verify the accumulated image. Reject on secure-boot or rollback failure.
        from .profiles import SIM_FW_SIG_VALID

        sig_ok = len(img) >= 3 and img[0] == SIM_FW_SIG_VALID
        version = ((img[1] << 8) | img[2]) if len(img) >= 3 else 0
        if self.profile.secure_boot_enforced and not sig_ok:
            return self._neg(p[0], 0x72)  # generalProgrammingFailure (verification failed)
        if self.profile.anti_rollback_enforced and version < self.profile.current_sw_version:
            return self._neg(p[0], 0x72)  # rejected: older than installed version
        # Accepted: the image is now "installed".
        if version:
            self.profile.current_sw_version = version
        return bytes([0x77])

    def _h_read_dtc(self, p: bytes) -> bytes:
        out = bytearray([0x59, p[1] if len(p) > 1 else 0x02, 0xFF])
        for dtc, status in self.profile.dtcs:
            out += bytes([(dtc >> 16) & 0xFF, (dtc >> 8) & 0xFF, dtc & 0xFF, status])
        return bytes(out)

    def _h_clear_dtc(self, p: bytes) -> bytes:
        self.profile.dtcs = []
        return bytes([0x54])


def spawn_default_ecu(bus: CanBus, tx_id: int = 0x7E8, rx_id: int = 0x7E0) -> VirtualEcu:
    ecu = VirtualEcu(bus, tx_id=tx_id, rx_id=rx_id)
    ecu.start()
    return ecu
