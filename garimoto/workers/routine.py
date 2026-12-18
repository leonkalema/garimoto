"""Routine control and DTC workers."""

from __future__ import annotations

from ..knowledge import r155_for
from .base import Worker, WorkerContext, register

# Routine ids worth probing. A short, safe list; extend per OEM profile.
PROBE_ROUTINES = [0x0203, 0xFF00, 0x0201, 0x0202]


class RoutineEnumeration(Worker):
    name = "routine_enumeration"
    description = "Discover callable RoutineControl routines and whether they gate on security."

    def run(self, ctx: WorkerContext) -> None:
        # Extended session, no security, to see what is reachable unauthenticated.
        ctx.uds.probe_service(bytes([0x10, 0x03]))
        for rid in PROBE_ROUTINES:
            payload = bytes([0x31, 0x01, (rid >> 8) & 0xFF, rid & 0xFF])
            positive, nrc, data = ctx.uds.probe_service(payload)
            ev = ctx.evidence.add(
                f"routine start 0x{rid:04X} (no security)",
                request=payload,
                response=(bytes([0x71, 0x01, (rid >> 8) & 0xFF, rid & 0xFF]) + data) if positive else b"",
                worker=self.name,
            )
            # A routine that exists answers either positive or with a non-0x31 NRC.
            exists = positive or (nrc is not None and nrc not in (0x31,))
            if not exists:
                continue
            ctx.cover("routines", f"0x{rid:04X}", "open" if positive else "gated")
            ctx.assets.upsert("routine", f"routine:0x{rid:04X}", label=f"routine 0x{rid:04X}")
            if positive:
                ctx.finding(
                    title=f"RoutineControl routine runs without security access (0x{rid:04X})",
                    severity="high",
                    detail=f"Routine 0x{rid:04X} started in the extended session with no "
                           "security access. Confirm its effect on the vehicle before any "
                           "further testing.",
                    asset_keys=[f"routine:0x{rid:04X}"],
                    evidence_ids=[ev.id],
                    r155_class=r155_for(self.name),
                    cwe="CWE-862",
                )
            else:
                ctx.exploration.add_fact(
                    f"Routine 0x{rid:04X} exists but is gated (NRC 0x{nrc:02X}).",
                    parent=ctx.exploration.goal.id,
                    anchors=[ev.id],
                )


class DtcHarvest(Worker):
    name = "dtc_harvest"
    description = "Read stored diagnostic trouble codes."

    def run(self, ctx: WorkerContext) -> None:
        payload = bytes([0x19, 0x02, 0xFF])
        positive, nrc, data = ctx.uds.probe_service(payload)
        if not positive:
            return
        ev = ctx.evidence.add(
            "read DTCs (status mask 0xFF)",
            request=payload,
            response=bytes([0x59]) + data,
            worker=self.name,
        )
        # data: [subfunc][availabilityMask][dtc(3)+status(1)]...
        body = data[2:] if len(data) >= 2 else b""
        count = len(body) // 4
        ctx.exploration.add_fact(
            f"{count} stored DTC(s) read.",
            parent=ctx.exploration.goal.id,
            anchors=[ev.id],
        )
        ctx.assets.upsert("ecu", "ecu:target", dtc_count=count)


register(RoutineEnumeration())
register(DtcHarvest())
