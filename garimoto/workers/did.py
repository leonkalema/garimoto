"""DID workers: read enumeration and writable-DID discovery."""

from __future__ import annotations

import re

from ..knowledge import r155_for
from ..protocol.uds import NegativeResponse
from ..safety.interlocks import WRITE
from ..transport.base import TransportTimeout
from .base import Worker, WorkerContext, register

# Standard identification DIDs plus a couple of common config ranges.
# Deduplicated, order preserved, so a DID in both the range and the extra list
# is probed once.
_RAW_DID_SET = (
    list(range(0xF180, 0xF1B0))      # identification block
    + [0x0100, 0x0200, 0xF1A0]       # common config / planted slots
)
DEFAULT_DID_SET = list(dict.fromkeys(_RAW_DID_SET))

SECRET_RE = re.compile(rb"(?i)(secret|key|pass|token|cert|priv)")


class DidEnumeration(Worker):
    name = "did_enumeration"
    description = "Read DIDs in the current session and flag sensitive ones readable unauthenticated."

    def run(self, ctx: WorkerContext) -> None:
        # Start from the default session so a read here means unauthenticated.
        ctx.uds.probe_service(bytes([0x10, 0x01]))
        readable: list[int] = []
        for did in DEFAULT_DID_SET:
            payload = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
            positive, nrc, data = ctx.uds.probe_service(payload)
            if not positive:
                continue
            value = data[2:] if len(data) >= 2 else b""
            ev = ctx.evidence.add(
                f"read DID 0x{did:04X} (default session)",
                request=payload,
                response=bytes([0x62]) + data,
                worker=self.name,
            )
            readable.append(did)
            ctx.assets.upsert("did", f"did:0x{did:04X}", label=f"DID 0x{did:04X}", value=value.hex())
            ctx.cover("dids", f"0x{did:04X}", "sensitive" if SECRET_RE.search(value) else "readable")
            if SECRET_RE.search(value):
                ctx.finding(
                    title=f"Sensitive data readable without authentication (DID 0x{did:04X})",
                    severity="high",
                    detail=f"DID 0x{did:04X} returns data that looks like a secret "
                           f"({value[:24]!r}) in the default session with no security access.",
                    asset_keys=[f"did:0x{did:04X}"],
                    evidence_ids=[ev.id],
                    r155_class=r155_for(self.name),
                    cwe="CWE-200",
                )
        if readable:
            ctx.exploration.add_fact(
                f"{len(readable)} DIDs readable in the default session.",
                parent=ctx.exploration.goal.id,
            )


class WritableDidDiscovery(Worker):
    name = "writable_did_discovery"
    description = "Test whether DIDs accept a write without security access."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(WRITE)
        if not ok:
            ctx.exploration.add_fact(
                f"Writable-DID testing skipped: {reason}.",
                parent=ctx.exploration.goal.id,
            )
            return

        ctx.uds.probe_service(bytes([0x10, 0x03]))  # extended, no security
        for did in (0x0100, 0x0200):
            # Read current value first so we can restore it.
            payload_r = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
            positive, _, data = ctx.uds.probe_service(payload_r)
            original = data[2:] if (positive and len(data) >= 2) else None
            if original is None:
                continue
            ctx.safety.check(WRITE)
            payload_w = bytes([0x2E, (did >> 8) & 0xFF, did & 0xFF]) + original
            positive, nrc, _ = ctx.uds.probe_service(payload_w)
            ev = ctx.evidence.add(
                f"write DID 0x{did:04X} without security (value restored)",
                request=payload_w,
                response=bytes([0x6E, (did >> 8) & 0xFF, did & 0xFF]) if positive else b"",
                worker=self.name,
            )
            if positive:
                ctx.finding(
                    title=f"DID writable without security access (0x{did:04X})",
                    severity="high",
                    detail=f"DID 0x{did:04X} accepted WriteDataByIdentifier in the extended "
                           "session with no security access. The original value was written "
                           "back unchanged.",
                    asset_keys=[f"did:0x{did:04X}"],
                    evidence_ids=[ev.id],
                    r155_class="7.2 Manipulation of vehicle data or code",
                    cwe="CWE-862",
                )


register(DidEnumeration())
register(WritableDidDiscovery())
