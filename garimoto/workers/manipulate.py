"""Diagnostics manipulation workers.

Two tests that abuse legitimate diagnostic services to change how the ECU
behaves on the vehicle, not just read from it.

- io_control (0x2F InputOutputControlByIdentifier): take control of an actuator
  through diagnostics. If the ECU grants control without security access, an
  attacker can force an output. The worker returns control to the ECU right
  after, so the actuator is not left driven.

- comm_control (0x28 CommunicationControl): tell the ECU to stop transmitting on
  the bus. If it obeys without security access, an attacker can silence a safety
  message. The worker re-enables communication right after.

Both change ECU state, so they are gated behind safety.allow_writes. On a real
ECU these move real actuators and silence real messages. Run only on a bench you
own, and expect the function to react.
"""

from __future__ import annotations

from ..knowledge import r155_for
from ..safety.interlocks import WRITE
from .base import Worker, WorkerContext, register

# Candidate IO-control DIDs to probe. Extend per OEM.
IO_CANDIDATES = [0x4101, 0x4001, 0x4201]

# shortTermAdjustment with a single state byte.
IO_CONTROL_ADJUST = 0x03
IO_RETURN_TO_ECU = 0x00


class IoControl(Worker):
    name = "io_control"
    description = "Take control of an actuator via 0x2F; flag control granted without security."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(WRITE)
        if not ok:
            ctx.cover_skip("io_control", reason)
            ctx.exploration.add_fact(
                f"IO control test skipped: {reason}. Enable safety.allow_writes.",
                parent=ctx.exploration.goal.id,
            )
            return

        ctx.uds.probe_service(bytes([0x10, 0x03]))  # extended session, no security
        for did in IO_CANDIDATES:
            payload = bytes([0x2F, (did >> 8) & 0xFF, did & 0xFF, IO_CONTROL_ADJUST, 0x01])
            ctx.safety.check(WRITE)
            positive, nrc, data = ctx.uds.probe_service(payload)
            if not positive:
                ctx.cover("io_control", f"0x{did:04X}", "gated" if nrc == 0x33 else "absent")
                continue
            # Return control to the ECU immediately so nothing stays driven.
            ctx.uds.probe_service(bytes([0x2F, (did >> 8) & 0xFF, did & 0xFF, IO_RETURN_TO_ECU]))
            ev = ctx.evidence.add(
                f"IO control granted on DID 0x{did:04X} without security (control returned)",
                request=payload,
                response=bytes([0x6F]) + data,
                worker=self.name,
            )
            ctx.cover("io_control", f"0x{did:04X}", "controllable")
            ctx.assets.upsert("actuator", f"actuator:0x{did:04X}", label=f"IO DID 0x{did:04X}")
            ctx.finding(
                title=f"Actuator controllable via diagnostics without security (0x{did:04X})",
                severity="high",
                detail=f"InputOutputControlByIdentifier granted control of DID 0x{did:04X} in "
                       "the extended session with no security access. An attacker with "
                       "diagnostic access can force this output. Control was returned to the ECU.",
                asset_keys=[f"actuator:0x{did:04X}"],
                evidence_ids=[ev.id],
                r155_class=r155_for("io_control") or "16.2 Software manipulation via diagnostic services",
                cwe="CWE-284",
            )


class CommControl(Worker):
    name = "comm_control"
    description = "Disable ECU transmission via 0x28; flag if accepted without security."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(WRITE)
        if not ok:
            ctx.cover_skip("comm_control", reason)
            ctx.exploration.add_fact(
                f"Communication control test skipped: {reason}. Enable safety.allow_writes.",
                parent=ctx.exploration.goal.id,
            )
            return

        ctx.uds.probe_service(bytes([0x10, 0x03]))  # extended session, no security
        # disableRxAndTx (0x03) on normal communication (0x01).
        payload = bytes([0x28, 0x03, 0x01])
        ctx.safety.check(WRITE)
        positive, nrc, data = ctx.uds.probe_service(payload)
        if not positive:
            ctx.cover("comm_control", "disable", "gated" if nrc == 0x33 else "refused")
            ctx.exploration.add_fact(
                f"Communication control refused (NRC 0x{nrc:02X})." if nrc else
                "Communication control got no response.",
                parent=ctx.exploration.goal.id,
            )
            return

        # Re-enable communication immediately.
        ctx.uds.probe_service(bytes([0x28, 0x00, 0x01]))
        ev = ctx.evidence.add(
            "ECU disabled Tx via 0x28 without security (re-enabled after)",
            request=payload,
            response=bytes([0x68]) + data,
            worker=self.name,
        )
        ctx.cover("comm_control", "disable", "accepted")
        ctx.assets.upsert("comm", "comm:0x28", label="CommunicationControl")
        ctx.finding(
            title="ECU communication can be disabled via diagnostics without security",
            severity="high",
            detail="CommunicationControl disableRxAndTx was accepted in the extended session "
                   "with no security access. An attacker can silence the ECU on the bus, "
                   "dropping safety and status messages. Communication was re-enabled after.",
            asset_keys=["comm:0x28"],
            evidence_ids=[ev.id],
            r155_class=r155_for("comm_control") or "4.3.2 Communication channels used to conduct unauthorized manipulation",
            cwe="CWE-284",
        )


register(IoControl())
register(CommControl())
