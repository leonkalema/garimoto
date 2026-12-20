"""The planner must reject off-schema LLM replies and never run an invented worker.

A model can return junk, a worker that is not permitted, or wrong types. None of
that may reach the run. On any invalid reply the planner falls back to the
deterministic pipeline and only ever returns a worker in the allowed list.
"""

from __future__ import annotations

from garimoto.agent.planner import Planner, _validate_decision


class _ReplyLLM:
    """Not a DeterministicLLM, so the planner takes the LLM branch."""

    name = "fake"

    def __init__(self, reply: str) -> None:
        self._reply = reply

    def complete(self, system: str, user: str) -> str:
        return self._reply

    def token_estimate(self) -> int:
        return 0


REMAINING = ["ecu_discovery", "service_discovery", "can_fuzz"]


def _next(reply):
    pl = Planner(_ReplyLLM(reply))
    return pl.next_intent(
        goal="g", available=REMAINING, ran=set(), state_summary="s",
        descriptions={w: "" for w in REMAINING},
    )


def test_valid_worker_is_honoured():
    i = _next('{"worker": "service_discovery", "args": {}, "rationale": "ok"}')
    assert i is not None and i.worker == "service_discovery"


def test_valid_done_returns_none():
    assert _next('{"done": true, "rationale": "finished"}') is None


def test_worker_not_in_list_falls_back_to_allowed():
    i = _next('{"worker": "rm_rf_everything", "rationale": "evil"}')
    assert i is not None and i.worker in REMAINING
    assert i.worker != "rm_rf_everything"


def test_garbage_reply_falls_back():
    i = _next("not json at all")
    assert i is not None and i.worker in REMAINING


def test_wrong_types_rejected():
    valid, *_ = _validate_decision({"worker": 123}, REMAINING)
    assert not valid
    valid, *_ = _validate_decision({"worker": "ecu_discovery", "args": "nope"}, REMAINING)
    assert not valid
