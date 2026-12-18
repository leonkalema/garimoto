"""Transfer/flash surface worker (UDS 0x34 RequestDownload).

Checks whether the flash download surface is reachable, and whether it opens
without security access. On many ECUs RequestDownload prepares or erases memory,
so this is a flash-class action: it runs only when the operator enables flash
actions in the safety config. Otherwise the worker reports that it was skipped.

It never sends TransferData (0x36). It probes the entry point only.
"""

from __future__ import annotations

from ..knowledge import r155_for
from ..safety.interlocks import FLASH
from .base import Worker, WorkerContext, register

# A minimal RequestDownload: dataFormatId 0x00, addr/len format 0x44,
# address 0, size 0x10. The point is the ECU's auth posture, not the transfer.
PROBE_DOWNLOAD = bytes([0x34, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10])


class TransferSurface(Worker):
    name = "transfer_surface"
    description = "Check the flash download surface (0x34) and whether it gates on security."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(FLASH)
        if not ok:
            ctx.cover_skip("flash", reason)
            ctx.exploration.add_fact(
                f"Flash surface check skipped: {reason}. Enable safety.allow_flash to probe 0x34.",
                parent=ctx.exploration.goal.id,
            )
            return

        # RequestDownload lives in the programming session.
        entered, _, _ = ctx.uds.probe_service(bytes([0x10, 0x02]))
        if not entered:
            ctx.exploration.add_fact(
                "Programming session (0x02) not reachable, flash surface not probed.",
                parent=ctx.exploration.goal.id,
            )
            return

        ctx.safety.check(FLASH)
        positive, nrc, data = ctx.uds.probe_service(PROBE_DOWNLOAD)
        ev = ctx.evidence.add(
            "RequestDownload 0x34 in programming session, no security",
            request=PROBE_DOWNLOAD,
            response=(bytes([0x74]) + data) if positive else (bytes([0x7F, 0x34, nrc or 0]) if nrc else b""),
            worker=self.name,
        )
        ctx.cover("flash", "0x34", "open" if positive else ("gated" if nrc == 0x33 else "other"))
        if positive:
            ctx.assets.upsert("flash", "flash:0x34", label="RequestDownload", gated=False)
            ctx.finding(
                title="Flash download surface opens without security access (0x34)",
                severity="critical",
                detail="RequestDownload was accepted in the programming session with no "
                       "security access. An unauthenticated flash path lets an attacker "
                       "write firmware. Confirm the full download sequence is gated.",
                asset_keys=["flash:0x34"],
                evidence_ids=[ev.id],
                r155_class=r155_for("transfer_surface") or "16.2 Software manipulation via diagnostic services",
                cwe="CWE-306",
            )
        elif nrc == 0x33:
            ctx.assets.upsert("flash", "flash:0x34", label="RequestDownload", gated=True)
            ctx.exploration.add_fact(
                "Flash download surface is gated behind security access (good).",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )
        elif nrc is not None:
            ctx.exploration.add_fact(
                f"RequestDownload returned NRC 0x{nrc:02X}.",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )


register(TransferSurface())
