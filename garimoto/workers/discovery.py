"""Recon workers: OBD probe and UDS service discovery."""

from __future__ import annotations

from ..knowledge import r155_for
from ..protocol import uds
from ..protocol.uds import NegativeResponse
from ..transport.base import TransportTimeout
from .base import Worker, WorkerContext, register

# Services worth probing for presence. A positive response, or a negative that
# is not "serviceNotSupported", both mean the service exists.
PROBE_SERVICES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x3E: "TesterPresent",
}

# A minimal, safe probe payload per service (sub-function or dummy args).
PROBE_PAYLOAD = {
    0x10: bytes([0x10, 0x01]),
    0x11: bytes([0x11, 0x01]),
    0x14: bytes([0x14, 0xFF, 0xFF, 0xFF]),
    0x19: bytes([0x19, 0x01, 0xFF]),
    0x22: bytes([0x22, 0xF1, 0x90]),
    0x23: bytes([0x23, 0x14, 0x00, 0x00, 0x00, 0x00, 0x01]),
    0x27: bytes([0x27, 0x01]),
    0x28: bytes([0x28, 0x00, 0x01]),
    0x2E: bytes([0x2E, 0x00, 0x00, 0x00]),
    0x31: bytes([0x31, 0x01, 0x00, 0x00]),
    0x34: bytes([0x34, 0x00, 0x11, 0x00, 0x00]),
    0x35: bytes([0x35, 0x00, 0x11, 0x00, 0x00]),
    0x3E: bytes([0x3E, 0x00]),
}


class ObdProbe(Worker):
    name = "obd_probe"
    description = "Check which OBD-II modes answer, for first contact."

    def run(self, ctx: WorkerContext) -> None:
        modes = ctx.obd.scan_modes()
        ctx.assets.upsert("ecu", "ecu:target", label=ctx.config.target.name)
        if modes:
            ctx.exploration.add_fact(
                f"OBD modes answering: {[hex(m) for m in modes]}",
                parent=ctx.exploration.goal.id,
            )
        else:
            ctx.exploration.add_fact("No OBD modes answered.", parent=ctx.exploration.goal.id)


class ServiceDiscovery(Worker):
    name = "service_discovery"
    description = "Probe which UDS services the ECU exposes in the default session."

    def run(self, ctx: WorkerContext) -> None:
        found: list[int] = []
        for sid, label in PROBE_SERVICES.items():
            payload = PROBE_PAYLOAD[sid]
            positive, nrc, data = ctx.uds.probe_service(payload)
            exists = positive or (nrc is not None and nrc != 0x11)
            ctx.cover("services", f"0x{sid:02X} {label}", "present" if exists else "absent")
            resp = b"" if not positive else bytes([sid + 0x40]) + data
            ev = ctx.evidence.add(
                f"probe service 0x{sid:02X} ({label})",
                request=payload,
                response=resp if positive else (bytes([0x7F, sid, nrc]) if nrc else b""),
                worker=self.name,
            )
            if exists:
                found.append(sid)
                ctx.assets.upsert(
                    "service", f"service:0x{sid:02X}", label=label,
                    nrc=nrc, positive=positive,
                )
                ctx.exploration.add_fact(
                    f"Service 0x{sid:02X} {label} is present.",
                    parent=ctx.exploration.goal.id,
                    anchors=[ev.id],
                )
        ctx.audit.append("decision", f"service discovery found {len(found)} services")
        if 0x27 in found:
            ctx.finding(
                title="Diagnostic services reachable over the bus",
                severity="info",
                detail=f"{len(found)} UDS services answer in the default session: "
                       + ", ".join(f"0x{s:02X}" for s in found),
                asset_keys=[f"service:0x{s:02X}" for s in found],
                r155_class=r155_for(self.name),
            )


register(ObdProbe())
register(ServiceDiscovery())
