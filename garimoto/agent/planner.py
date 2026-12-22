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
    "pqc_readiness",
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
        self.last_reject = ""

    def _deterministic_next(self, available: list[str], ran: set[str]) -> Intent | None:
        for name in self.pipeline:
            if name in available and name not in ran:
                return Intent(worker=name, args={}, rationale="pipeline order")
        # Any registered worker not in the pipeline, run once.
        for name in available:
            if name not in ran:
                return Intent(worker=name, args={}, rationale="remaining worker")
        return None

    def next_intent(self, *, goal: str, available: list[str], ran: set[str], state_summary: str, descriptions: dict | None = None) -> Intent | None:
        if isinstance(self.llm, DeterministicLLM):
            return self._deterministic_next(available, ran)

        remaining = [w for w in available if w not in ran]
        if not remaining:
            return None
        desc = descriptions or {}
        worker_lines = "\n".join(f"- {w}: {desc.get(w, '')}".rstrip() for w in remaining)
        user = (
            f"Goal: {goal}\n"
            f"Workers already run: {sorted(ran) or 'none'}\n"
            f"Workers available now (name: what the test does):\n{worker_lines}\n"
            f"State so far:\n{state_summary}\n"
            "Choose the next worker by its exact name."
        )
        reason = ""
        try:
            raw = self.llm.complete(PLANNER_SYSTEM, user).strip()
            decision = _parse_json_object(raw)
            valid, done, worker, args, rationale, why = _validate_decision(decision, remaining)
            if valid and done:
                return None
            if valid:
                return Intent(worker=worker, args=args, rationale=rationale)
            reason = why
        except Exception as exc:
            reason = f"unparseable reply: {exc}"
        # Reject anything off-schema and fall back, so a bad or out-of-scope reply
        # never stalls the run and never runs a worker the model invented.
        self.last_reject = reason
        fb = self._deterministic_next(available, ran)
        if fb is not None and reason:
            fb = Intent(worker=fb.worker, args=fb.args,
                        rationale=f"fallback (planner reply rejected: {reason}); {fb.rationale}")
        return fb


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


def _validate_decision(decision, remaining):
    """Strict schema for a planner decision.

    Accepts exactly two shapes and nothing else:
      {"done": true, "rationale": "<str>"}
      {"worker": "<name in remaining>", "args": {<obj>}, "rationale": "<str>"}
    Returns (valid, done, worker, args, rationale, why). On invalid, why says
    what failed so the run can log the rejection and fall back deterministically.
    """
    if not isinstance(decision, dict):
        return (False, False, None, {}, "", "reply was not a JSON object")
    if decision.get("done") is True:
        rat = decision.get("rationale", "")
        if not isinstance(rat, str):
            return (False, False, None, {}, "", "done rationale is not a string")
        return (True, True, None, {}, rat, "")
    worker = decision.get("worker")
    if not isinstance(worker, str):
        return (False, False, None, {}, "", "missing or non-string worker")
    if worker not in remaining:
        return (False, False, None, {}, "", f"worker {worker!r} is not in the allowed list")
    args = decision.get("args", {})
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return (False, False, None, {}, "", "args is not an object")
    rationale = decision.get("rationale", "llm choice")
    if not isinstance(rationale, str):
        return (False, False, None, {}, "", "rationale is not a string")
    return (True, False, worker, args, rationale, "")
