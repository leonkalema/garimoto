"""Session escalation worker.

Finds which diagnostic sessions the ECU will enter and records them. Entering a
non-default session is not itself a weakness, but it maps the surface that later
workers use, and an ECU that opens a programming session with no authentication
is worth flagging.
"""

from __future__ import annotations

from ..knowledge import r155_for
from ..protocol import uds
from ..protocol.uds import NegativeResponse
from .base import Worker, WorkerContext, register

SESSIONS = {
    0x01: "default",
    0x02: "programming",
    0x03: "extendedDiagnostic",
    0x04: "safetySystemDiagnostic",
}


class SessionEscalation(Worker):
    name = "session_escalation"
    description = "Discover which UDS sessions the ECU will enter."

    def run(self, ctx: WorkerContext) -> None:
        entered: list[int] = []
        for sess, label in SESSIONS.items():
            payload = bytes([0x10, sess])
            positive, nrc, data = ctx.uds.probe_service(payload)
            ev = ctx.evidence.add(
                f"session control -> {label}",
                request=payload,
                response=(bytes([0x50, sess]) + data) if positive else b"",
                worker=self.name,
            )
            ctx.cover("sessions", f"0x{sess:02X} {label}", "entered" if positive else "refused")
            if positive:
                entered.append(sess)
                ctx.assets.upsert("session", f"session:0x{sess:02X}", label=label, entered=True)
                ctx.exploration.add_fact(
                    f"Entered {label} session (0x{sess:02X}).",
                    parent=ctx.exploration.goal.id,
                    anchors=[ev.id],
                )
        # Return to default so later workers start clean.
        ctx.uds.probe_service(bytes([0x10, 0x01]))

        if 0x02 in entered:
            ctx.finding(
                title="Programming session enters without prior authentication",
                severity="medium",
                detail="The ECU accepted DiagnosticSessionControl into the programming "
                       "session (0x02) from the default session with no security access. "
                       "Confirm whether this is gated at a later step before flashing.",
                asset_keys=["session:0x02"],
                r155_class=r155_for(self.name),
                cwe="CWE-306",
            )


register(SessionEscalation())
