"""The planner. Chooses the next worker to run.

Two modes share one interface:

- Deterministic. Walks a fixed, sensible pipeline. No model, no key, no network.
  This is what the test suite and offline runs use. It is also the fallback when
  an LLM reply does not parse.

- LLM. Describes the state and the available workers to the model and asks for a
  JSON decision: which worker next and why, or that the run is done. Any parse
  failure falls back to the deterministic choice, so a bad model reply never
  stalls a run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .llm import ChatLLM, DeterministicLLM

# A sensible default order. Recon first, then access, then the deeper probes.
DEFAULT_PIPELINE = [
    "ecu_discovery",
    "obd_probe",
    "service_discovery",
    "session_escalation",
    "security_access",
    "auth_probe",
    "did_enumeration",
    "io_control",
    "comm_control",
    "memory_read",
    "firmware_extract",
    "transfer_surface",
    "secure_boot_tamper",
    "anti_rollback",
    "routine_enumeration",
    "dtc_harvest",
    "can_fuzz",
]


@dataclass
class Intent:
    worker: str
    args: dict
    rationale: str


PLANNER_SYSTEM = """You are the planner for an automotive security pentest agent.
You pick the next test to run against one ECU on an isolated bench bus.
You never invent ECU behaviour. You only choose from the worker list given.
Reply with one JSON object and nothing else:
{"worker": "<name>", "args": {}, "rationale": "<short reason>"}
or {"done": true, "rationale": "<why finished>"} when no useful test remains."""


class Planner:
    def __init__(self, llm: ChatLLM, pipeline: list[str] | None = None) -> None:
        self.llm = llm
        self.pipeline = pipeline or list(DEFAULT_PIPELINE)

    def _deterministic_next(self, available: list[str], ran: set[str]) -> Intent | None:
        for name in self.pipeline:
            if name in available and name not in ran:
                return Intent(worker=name, args={}, rationale="pipeline order")
        # Any registered worker not in the pipeline, run once.
        for name in available:
            if name not in ran:
                return Intent(worker=name, args={}, rationale="remaining worker")
        return None

    def next_intent(self, *, goal: str, available: list[str], ran: set[str], state_summary: str) -> Intent | None:
        if isinstance(self.llm, DeterministicLLM):
            return self._deterministic_next(available, ran)

        remaining = [w for w in available if w not in ran]
        if not remaining:
            return None
        user = (
            f"Goal: {goal}\n"
            f"Workers already run: {sorted(ran) or 'none'}\n"
            f"Workers available now: {remaining}\n"
            f"State so far:\n{state_summary}\n"
            "Choose the next worker."
        )
        try:
            raw = self.llm.complete(PLANNER_SYSTEM, user).strip()
            decision = _parse_json_object(raw)
            if decision.get("done"):
                return None
            worker = decision.get("worker")
            if worker in remaining:
                return Intent(
                    worker=worker,
                    args=decision.get("args", {}) or {},
                    rationale=decision.get("rationale", "llm choice"),
                )
        except Exception:
            pass
        # Fall back so a bad reply never stalls the run.
        return self._deterministic_next(available, ran)


def _parse_json_object(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lstrip().lower().startswith("json"):
            text = text.lstrip()[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in reply")
    return json.loads(text[start:end + 1])
