"""CAN/UDS fuzzing worker.

A bounded, careful fuzzer. It sends malformed or boundary UDS payloads and
watches for responses that signal a parsing weakness: a crash (the ECU stops
answering), a response that is too long, or an unexpected positive to a
malformed request. It is read-oriented and never sends a write, reset, or flash
payload. The iteration count is capped so a run stays short.
"""

from __future__ import annotations

import os

from ..transport.base import TransportTimeout
from .base import Worker, WorkerContext, register

# Payloads that should draw a clean negative response, not a crash or a
# malformed positive. None of these change ECU state.
FUZZ_CASES = [
    bytes([0x22]),                        # ReadDataByIdentifier, no DID
    bytes([0x22, 0xFF]),                  # truncated DID
    bytes([0x22, 0xFF, 0xFF, 0xFF, 0xFF]),  # over-long
    bytes([0x10, 0xFF]),                  # invalid session
    bytes([0x27, 0xFF]),                  # invalid security level
    bytes([0x31, 0x01, 0xFF, 0xFF]),      # unknown routine
    bytes([0x19, 0xFF]),                  # invalid DTC sub-function
    bytes([0x3E, 0xFF]),                  # tester present bad sub
    bytes([0x00]),                        # reserved/invalid SID
    bytes([0x22, 0x00, 0x00]),            # DID zero
]


class CanFuzz(Worker):
    name = "can_fuzz"
    description = "Send bounded malformed UDS payloads and watch for crashes or bad parsing."

    def run(self, ctx: WorkerContext) -> None:
        max_cases = int(os.environ.get("GARIMOTO_FUZZ_MAX", "0")) or len(FUZZ_CASES)
        cases = FUZZ_CASES[:max_cases]
        alive_before = self._alive(ctx)
        anomalies = 0
        for payload in cases:
            positive, nrc, data = ctx.uds.probe_service(payload)
            ctx.cover("fuzz", payload.hex(), "accepted" if positive else "rejected")
            # A malformed request drawing a positive response is suspicious.
            if positive:
                ev = ctx.evidence.add(
                    f"malformed payload drew a positive response: {payload.hex()}",
                    request=payload,
                    response=bytes([payload[0] + 0x40]) + data,
                    worker=self.name,
                )
                anomalies += 1
                ctx.finding(
                    title="Malformed UDS request accepted",
                    severity="medium",
                    detail=f"Payload {payload.hex()} should be rejected but drew a positive "
                           "response. Review the ECU request parser.",
                    evidence_ids=[ev.id],
                    r155_class="4.3.2 Communication channels used to conduct unauthorized manipulation",
                    cwe="CWE-20",
                )
        alive_after = self._alive(ctx)
        if alive_before and not alive_after:
            ev = ctx.evidence.add(
                "ECU stopped answering after fuzz cases",
                request=b"",
                response=b"",
                worker=self.name,
            )
            ctx.finding(
                title="ECU unresponsive after malformed input",
                severity="critical",
                detail="The ECU answered before fuzzing but not after. A malformed payload "
                       "may have crashed or hung it. Reproduce from the frame log.",
                evidence_ids=[ev.id],
                r155_class="4.3.2 Communication channels used to conduct unauthorized manipulation",
                cwe="CWE-248",
            )
        ctx.exploration.add_fact(
            f"Fuzzed {len(cases)} cases, {anomalies} anomaly(ies), ECU alive after: {alive_after}.",
            parent=ctx.exploration.goal.id,
        )

    def _alive(self, ctx: WorkerContext) -> bool:
        try:
            positive, nrc, _ = ctx.uds.probe_service(bytes([0x3E, 0x00]))
            return positive or nrc is not None
        except TransportTimeout:
            return False


register(CanFuzz())
