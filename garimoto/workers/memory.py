"""Memory-read worker (UDS 0x23 ReadMemoryByAddress).

Probes whether the ECU serves raw memory reads, and whether it does so without
security access. An unauthenticated memory read is a direct data-extraction
weakness: it can leak keys, calibration, and secrets straight off the device.
"""

from __future__ import annotations

from ..knowledge import r155_for
from ..protocol.uds import NegativeResponse
from ..transport.base import TransportTimeout
from .base import Worker, WorkerContext, register

# A small, safe probe: read a few bytes from a low address in the default session.
PROBE_ADDRESS = 0x00000000
PROBE_SIZE = 16


class MemoryRead(Worker):
    name = "memory_read"
    description = "Probe ReadMemoryByAddress (0x23) and flag unauthenticated reads."

    def run(self, ctx: WorkerContext) -> None:
        # Default session, no security: a success here means unauthenticated read.
        ctx.uds.probe_service(bytes([0x10, 0x01]))
        payload = bytes([0x23, 0x24]) + PROBE_ADDRESS.to_bytes(4, "big") + PROBE_SIZE.to_bytes(2, "big")
        positive, nrc, data = ctx.uds.probe_service(payload)
        ev = ctx.evidence.add(
            f"read memory 0x{PROBE_ADDRESS:08X} size {PROBE_SIZE} (default session)",
            request=payload,
            response=(bytes([0x63]) + data) if positive else (bytes([0x7F, 0x23, nrc or 0]) if nrc else b""),
            worker=self.name,
        )
        ctx.cover("memory", "0x23", "unauthenticated" if positive else ("gated" if nrc is not None else "absent"))
        if positive:
            ctx.assets.upsert("memory", "memory:0x23", label="ReadMemoryByAddress", unauthenticated=True)
            ctx.finding(
                title="Memory readable without authentication (0x23)",
                severity="high",
                detail=f"ReadMemoryByAddress returned {len(data)} bytes from "
                       f"0x{PROBE_ADDRESS:08X} in the default session with no security access. "
                       "Raw memory reads can leak keys, calibration and secrets.",
                asset_keys=["memory:0x23"],
                evidence_ids=[ev.id],
                r155_class=r155_for("memory_read") or "7.1 Extraction of vehicle data or code",
                cwe="CWE-200",
            )
        elif nrc is not None:
            ctx.assets.upsert("memory", "memory:0x23", label="ReadMemoryByAddress", unauthenticated=False)
            ctx.exploration.add_fact(
                f"ReadMemoryByAddress present but gated (NRC 0x{nrc:02X}).",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )


register(MemoryRead())
