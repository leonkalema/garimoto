"""Authentication service probe (UDS 0x29).

The 0x29 Authentication service is the certificate-based access method from
ISO 14229:2020, newer than 0x27 security access. This worker checks whether the
ECU implements it and records its posture. It does not attempt a certificate
exchange, which needs real certificates.
"""

from __future__ import annotations

from .base import Worker, WorkerContext, register


class AuthProbe(Worker):
    name = "auth_probe"
    description = "Probe the UDS 0x29 Authentication service for presence and posture."

    def run(self, ctx: WorkerContext) -> None:
        ctx.uds.probe_service(bytes([0x10, 0x03]))  # extended session
        # deAuthenticate is the safest sub-function to probe for presence.
        positive, nrc, data = ctx.uds.probe_service(bytes([0x29, 0x00]))
        present = positive or (nrc is not None and nrc != 0x11)
        ev = ctx.evidence.add(
            "authentication service probe (0x29 deAuthenticate)",
            request=bytes([0x29, 0x00]),
            response=(bytes([0x69]) + data) if positive else (bytes([0x7F, 0x29, nrc or 0]) if nrc else b""),
            worker=self.name,
        )
        ctx.cover("auth_service", "0x29", "present" if present else "absent")
        if not present:
            ctx.exploration.add_fact(
                "Authentication service 0x29 not implemented.",
                parent=ctx.exploration.goal.id,
            )
            return

        ctx.assets.upsert("auth", "auth:0x29", label="Authentication (0x29)", present=True)
        ctx.finding(
            title="Certificate-based Authentication service present (0x29)",
            severity="info",
            detail="The ECU implements UDS 0x29. This is stronger than 0x27 seed/key. "
                   "Check that 0x27 is not also exposed as a weaker parallel path, which "
                   "would undercut the certificate-based access.",
            asset_keys=["auth:0x29"],
            evidence_ids=[ev.id],
            r155_class="19.1 Weak access control or authentication on functions",
        )


register(AuthProbe())
