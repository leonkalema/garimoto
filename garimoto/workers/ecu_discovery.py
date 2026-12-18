"""Bus-wide ECU discovery.

A real bench has more than one ECU on the bus. Before testing a single target,
this worker sweeps a set of candidate request ids, sends a harmless
DiagnosticSessionControl (default session), and records every id that answers.
Each responder becomes an ECU asset the report lists.

It works at the CAN layer, so it needs a raw bus (ctx.can_bus). On a DoIP link
there is no CAN bus, so it degrades to noting that discovery was skipped.
"""

from __future__ import annotations

from ..protocol.uds import UdsClient
from ..transport.base import CanBus
from ..transport.isotp import IsoTpLink
from .base import Worker, WorkerContext, register

# Standard 11-bit UDS physical request ids, response = request + 8.
DEFAULT_REQUEST_IDS = list(range(0x7E0, 0x7E8))
RESPONSE_OFFSET = 0x08


class EcuDiscovery(Worker):
    name = "ecu_discovery"
    description = "Sweep the bus for responding ECUs before testing one target."

    def run(self, ctx: WorkerContext) -> None:
        bus: CanBus | None = ctx.can_bus
        if bus is None:
            ctx.exploration.add_fact(
                "Bus-wide ECU discovery skipped: no CAN bus on this transport.",
                parent=ctx.exploration.goal.id,
            )
            return

        probe_timeout = ctx.config.budget.probe_timeout_sec
        found: list[tuple[int, int]] = []
        for req_id in DEFAULT_REQUEST_IDS:
            resp_id = req_id + RESPONSE_OFFSET
            link = IsoTpLink(bus, tx_id=req_id, rx_id=resp_id)
            probe = UdsClient(link, timeout=probe_timeout, probe_timeout=probe_timeout)
            positive, nrc, data = probe.probe_service(bytes([0x10, 0x01]))
            answered = positive or (nrc is not None)
            if not answered:
                continue
            found.append((req_id, resp_id))
            ctx.cover("ecus", f"0x{req_id:03X}", "present")
            resp = (bytes([0x50, 0x01]) + data) if positive else bytes([0x7F, 0x10, nrc or 0])
            ev = ctx.evidence.add(
                f"ECU responded at request 0x{req_id:03X} / response 0x{resp_id:03X}",
                request=bytes([0x10, 0x01]),
                response=resp,
                worker=self.name,
            )
            ctx.assets.upsert(
                "ecu",
                f"ecu:0x{req_id:03X}",
                label=f"ECU req 0x{req_id:03X} resp 0x{resp_id:03X}",
                request_id=req_id,
                response_id=resp_id,
            )
            ctx.exploration.add_fact(
                f"ECU found at 0x{req_id:03X} (responds on 0x{resp_id:03X}).",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )

        ctx.audit.append("decision", f"ECU discovery found {len(found)} responder(s)")
        if len(found) > 1:
            ctx.finding(
                title=f"{len(found)} ECUs reachable on the bus",
                severity="info",
                detail="Responders at: "
                + ", ".join(f"0x{req:03X}" for req, _ in found)
                + ". Each is a diagnostic surface worth its own assessment.",
                asset_keys=[f"ecu:0x{req:03X}" for req, _ in found],
                r155_class="16.1 Unprotected or insecure diagnostic access",
            )


register(EcuDiscovery())
