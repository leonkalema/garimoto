"""Safety interlocks. The brakes that keep a bench run from bricking an ECU.

The gate is consulted before any action with side effects. A read is always
allowed. A write, an ECU reset, or a flash action is blocked unless the config
explicitly allows that class and the operator has confirmed a bench target. In
dry-run the gate blocks every state-changing action and the agent records what
it would have done.
"""

from __future__ import annotations

from ..config import SafetyConfig


class SafetyViolation(Exception):
    """An action was blocked by the safety gate."""


# Action classes.
READ = "read"
WRITE = "write"
RESET = "reset"
FLASH = "flash"
SECACCESS = "security_access"

# State-changing UDS service IDs mapped to the action class that governs them.
# Anything not listed is treated as a read and always allowed.
STATE_CHANGING_SID = {
    0x11: RESET,   # ECUReset
    0x14: WRITE,   # ClearDiagnosticInformation
    0x28: WRITE,   # CommunicationControl
    0x2E: WRITE,   # WriteDataByIdentifier
    0x2F: WRITE,   # InputOutputControlByIdentifier
    0x34: FLASH,   # RequestDownload
    0x35: FLASH,   # RequestUpload
    0x36: FLASH,   # TransferData
    0x37: FLASH,   # RequestTransferExit
}


class SafetyGate:
    def __init__(self, cfg: SafetyConfig) -> None:
        self.cfg = cfg

    def require_bench(self) -> None:
        if not self.cfg.bench_confirmed:
            raise SafetyViolation(
                "target not confirmed as a bench or isolated lab bus. "
                "Set safety.bench_confirmed = true only for a target you own and have isolated."
            )

    def allows(self, action: str) -> tuple[bool, str]:
        """Return (allowed, reason). Reason explains a block."""
        if action == READ:
            return True, "reads allowed"
        if not self.cfg.bench_confirmed:
            return False, "bench not confirmed"
        if self.cfg.dry_run and action in (WRITE, RESET, FLASH):
            return False, "dry-run blocks state-changing actions"
        if action == WRITE and not self.cfg.allow_writes:
            return False, "writes not enabled (safety.allow_writes)"
        if action == RESET and not self.cfg.allow_ecu_reset:
            return False, "ECU reset not enabled (safety.allow_ecu_reset)"
        if action == FLASH and not self.cfg.allow_flash:
            return False, "flash not enabled (safety.allow_flash)"
        if action == SECACCESS:
            return True, "security access probing allowed on a confirmed bench"
        return True, "allowed"

    def sid_allowed(self, sid: int) -> tuple[bool, str]:
        """Whether a raw UDS SID may be put on the wire under the current config."""
        return self.allows(STATE_CHANGING_SID.get(sid, READ))

    def check(self, action: str) -> None:
        ok, reason = self.allows(action)
        if not ok:
            raise SafetyViolation(f"{action} blocked: {reason}")
