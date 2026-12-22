"""PQC migration readiness worker.

One question: can the ECU diagnostic path carry a post-quantum signature of the
required size over ISO-TP? It tests transport carrying capacity, not crypto. It
never claims a signature verifies. A timeout is never read as a size limit. A
size finding is raised only when the classical baseline was delivered and the
receiver explicitly refused a larger size with a flow-control overflow.
"""

from __future__ import annotations

from .base import Worker, WorkerContext, register

# Signature sizes in bytes. ECDSA P-256 raw (r||s) baseline, ML-DSA from FIPS 204.
SIG_SIZES = [
    ("ECDSA P-256", 64),
    ("ML-DSA-44", 2420),
    ("ML-DSA-65", 3309),
    ("ML-DSA-87", 4627),
]

_ISOTP_CLASSIC_MAX = 4095
NRC_SERVICE_NOT_SUPPORTED = 0x11


def _auth_payload(total: int) -> bytes:
    # UDS 0x29 subfunction 0x01, then non-secret filler to reach the target size.
    return bytes([0x29, 0x01]) + b"\x00" * max(0, total - 2)


def _row(name: str, sig: int, res: dict) -> dict:
    msg = sig + 2  # 0x29 subfunction prefix; CAN and ISO-TP framing excluded
    return {
        "profile": name,
        "signature_bytes": sig,
        "message_bytes": msg,
        "length_format": "classic" if msg <= _ISOTP_CLASSIC_MAX else "extended",
        "transport": res["transport"],
        "response_code": (f"0x{res['nrc']:02X}" if res.get("nrc") is not None else None),
    }


class PqcReadiness(Worker):
    name = "pqc_readiness"
    description = "Test whether the diagnostic path can carry post-quantum signature sizes over ISO-TP."

    def run(self, ctx: WorkerContext) -> None:
        rows = []

        # Baseline first. If the classical size does not even arrive, the whole
        # comparison is inconclusive and no size claim is made.
        base_name, base_sz = SIG_SIZES[0]
        base = ctx.uds.classify_send(_auth_payload(base_sz))
        base_row = _row(base_name, base_sz, base)
        rows.append(base_row)
        ctx.cover("pqc_readiness", f"{base_name} sig {base_sz}B msg {base_sz + 2}B", base["transport"])

        extras = {
            "target": ctx.config.target.name,
            "service": "UDS Authentication (0x29)",
            "transport": "CAN / ISO-TP",
            "verification": "not_assessed",
            "rows": rows,
        }
        ctx.exploration.extras["pqc_readiness"] = extras

        if base["transport"] != "delivered":
            ctx.cover_skip("pqc_readiness", f"classical baseline {base['transport']}, no size comparison")
            ctx.exploration.add_fact(
                f"PQC readiness inconclusive: classical baseline was {base['transport']}.",
                parent=ctx.exploration.goal.id,
            )
            return

        # Application note: the baseline arrived, but if the ECU reports the auth
        # service unsupported, the signature-bearing flow is not implemented. The
        # transport result still stands.
        if base.get("nrc") == NRC_SERVICE_NOT_SUPPORTED:
            extras["auth_flow"] = "unsupported"
            ctx.exploration.add_fact(
                "0x29 authentication is not implemented on this ECU. Transport capacity "
                "is still assessed; application handling is unsupported.",
                parent=ctx.exploration.goal.id,
            )

        rejected = []
        for name, sz in SIG_SIZES[1:]:
            res = ctx.uds.classify_send(_auth_payload(sz))
            rows.append(_row(name, sz, res))
            ctx.cover("pqc_readiness", f"{name} sig {sz}B msg {sz + 2}B", res["transport"])
            if res["transport"] == "size_rejected":
                rejected.append(name)

        largest_ok = max((r["signature_bytes"] for r in rows if r["transport"] == "delivered"), default=0)
        extras["largest_delivered_bytes"] = largest_ok

        table = ", ".join(f"{r['profile']} {r['signature_bytes']}B={r['transport']}" for r in rows)
        ev = ctx.evidence.add(
            f"PQC transport readiness, 0x29 over ISO-TP: {table}",
            request=_auth_payload(base_sz),
            response=b"",
            worker=self.name,
        )
        extras["evidence_id"] = ev.id
        ctx.exploration.add_fact(
            f"Largest signature size delivered: {largest_ok} bytes. "
            "Cryptographic verification not assessed.",
            parent=ctx.exploration.goal.id,
        )

        if rejected:
            ctx.finding(
                title="Diagnostic path cannot carry post-quantum signature sizes",
                severity="info",
                detail=(
                    f"The 0x29 authentication path delivered the classical baseline "
                    f"({base_sz} bytes) but the receiver refused these sizes with a flow-"
                    f"control overflow: {', '.join(rejected)}. Migrating diagnostic "
                    "authentication to those schemes needs transport changes on this ECU. "
                    "This measures carrying capacity only, not signature verification."
                ),
                evidence_ids=[ev.id],
                r155_class="UN R156 software update capability (PQC migration readiness)",
            )


register(PqcReadiness())
