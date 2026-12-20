"""The agent. Runs the planner-worker loop against one target.

The loop: the planner picks the next worker, the worker runs against the target
through the UDS client, writes assets, facts, findings and evidence, and the
loop repeats until the planner is done or a budget is hit. A verifier pass at
the end re-hashes evidence and checks the audit chain so the result is sound.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..config import Config
from ..evidence.audit import AuditLog
from ..evidence.store import EvidenceStore, FrameLog
from ..protocol.obd import ObdClient
from ..protocol.uds import UdsClient
from ..safety.interlocks import SafetyGate, SafetyViolation
from ..transport.base import DiagLink
from .budget import Budget, BudgetExceeded
from .coverage import Coverage
from .graph import AssetGraph, ExplorationGraph
from .llm import build_llm
from .planner import Planner, Intent
from ..workers import registry, WorkerContext


@dataclass
class RunResult:
    config: Config
    assets: AssetGraph
    exploration: ExplorationGraph
    evidence: EvidenceStore
    frames: FrameLog
    audit: AuditLog
    coverage: Coverage
    workers_run: list[str] = field(default_factory=list)
    verified: bool = False
    stopped_reason: str = ""
    findings_at_planner_stop: int = -1  # findings the planner found before the floor ran the rest

    def summary(self) -> str:
        sev_order = ["critical", "high", "medium", "low", "info"]
        counts = {s: 0 for s in sev_order}
        for f in self.exploration.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        parts = [f"{counts[s]} {s}" for s in sev_order if counts.get(s)]
        return (
            f"{len(self.exploration.findings)} findings ("
            + ", ".join(parts) + ") across "
            + f"{len(self.assets.all())} assets. Evidence integrity: {'verified' if self.verified else 'FAILED'}."
        )


class Agent:
    def __init__(self, config: Config, link: DiagLink, can_bus=None, progress=None) -> None:
        config.validate()
        self.config = config
        self._progress = progress
        self._turn = 0
        self.can_bus = can_bus
        self.assets = AssetGraph()
        self.exploration = ExplorationGraph(config.goal)
        self.evidence = EvidenceStore()
        self.frames = FrameLog()
        self.audit = AuditLog()
        self.safety = SafetyGate(config.safety)
        # Record every payload for replay, then gate it: a denied-class SID is
        # blocked at the wire before it can reach the ECU, whoever sends it.
        from ..transport.record import RecordingLink
        from ..transport.safety_link import SafetyLink
        self.link = SafetyLink(RecordingLink(link, self.frames), self.safety, self.audit)
        link = self.link
        self.budget = Budget(config.budget)
        self.coverage = Coverage()
        self.llm = build_llm(config.llm)
        self.planner = Planner(self.llm)
        self.uds = UdsClient(
            link,
            timeout=config.budget.per_worker_timeout_sec,
            probe_timeout=config.budget.probe_timeout_sec,
        )
        self.obd = ObdClient(link, timeout=config.budget.probe_timeout_sec)

    def _available_workers(self) -> list[str]:
        names = list(registry().keys())
        if self.config.enabled_workers:
            names = [n for n in names if n in self.config.enabled_workers]
        return names

    def _state_summary(self) -> str:
        assets = self.assets.all()
        lines = [f"assets: {len(assets)}"]
        for a in assets[:20]:
            lines.append(f"  {a.kind} {a.key} {a.label}")
        lines.append(f"findings so far: {len(self.exploration.findings)}")
        for f in self.exploration.findings:
            lines.append(f"  [{f.severity}] {f.title}")
        return "\n".join(lines)

    def _emit(self, msg: str) -> None:
        if self._progress is not None:
            try:
                self._progress(msg)
            except Exception:
                pass

    def _planner_label(self) -> str:
        prov = self.config.llm.provider
        if prov == "deterministic":
            return prov
        model = self.config.llm.planner_model or self.config.llm.model or "?"
        return f"{prov}:{model}"

    def run(self) -> RunResult:
        self.audit.append("note", "run started", goal=self.config.goal, target=self.config.target.name)

        # Safety: refuse to run against anything not confirmed as a bench target.
        try:
            self.safety.require_bench()
        except SafetyViolation as exc:
            self.audit.append("decision", "run refused by safety gate", reason=str(exc))
            result = self._result()
            result.stopped_reason = str(exc)
            return result

        ctx = WorkerContext(
            config=self.config,
            uds=self.uds,
            obd=self.obd,
            assets=self.assets,
            exploration=self.exploration,
            evidence=self.evidence,
            frames=self.frames,
            audit=self.audit,
            safety=self.safety,
            can_bus=self.can_bus,
            coverage=self.coverage,
        )

        ran: set[str] = set()
        reason = "planner finished"
        # Coverage floor: once set, drain any workers the planner left unrun.
        # The planner picks order and priority, but it may not end a scan while
        # registered workers have never run. An LLM that stops early would under-
        # test the ECU and miss findings, so completeness is enforced here.
        drain = None
        # Watchdog baseline: is the ECU alive before we start?
        self._was_alive = self._check_liveness()
        try:
            while True:
                self.budget.tick_turn()
                self._turn += 1
                if drain is None:
                    if self.config.llm.provider != "deterministic":
                        self._emit(f"turn {self._turn}: planner ({self._planner_label()}) deciding...")
                    avail = self._available_workers()
                    reg = registry()
                    intent = self.planner.next_intent(
                        goal=self.config.goal,
                        available=avail,
                        ran=ran,
                        state_summary=self._state_summary(),
                        descriptions={n: reg[n].description for n in avail if n in reg},
                    )
                    if intent is None:
                        remaining = [w for w in self._available_workers() if w not in ran]
                        if not remaining:
                            self._emit("planner finished, all workers covered")
                            break
                        drain = remaining
                        self._findings_at_stop = len(self.exploration.findings)
                        reason = "coverage floor: ran remaining workers after planner stopped early"
                        self._emit(
                            f"coverage floor: planner stopped with {len(remaining)} worker(s) unrun; "
                            "running them so the scan is complete"
                        )
                if drain is not None:
                    nextname = None
                    while drain:
                        cand = drain.pop(0)
                        if cand not in ran:
                            nextname = cand
                            break
                    if nextname is None:
                        break
                    intent = Intent(
                        worker=nextname,
                        args={},
                        rationale="coverage floor: every registered worker must run before the scan finishes",
                    )
                worker = registry().get(intent.worker)
                if worker is None:
                    ran.add(intent.worker)
                    continue
                self.audit.append("decision", f"run worker {intent.worker}", rationale=intent.rationale)
                self._emit(f"  -> {intent.worker}: {intent.rationale}")
                self.budget.throttle()
                before = len(self.exploration.findings)
                try:
                    worker.run(ctx)
                except SafetyViolation as exc:
                    self.audit.append("note", f"worker {intent.worker} hit safety gate", reason=str(exc))
                    self._emit(f"     {intent.worker} stopped by safety gate")
                except Exception as exc:  # a worker failure should not kill the run
                    self.audit.append("note", f"worker {intent.worker} error", error=repr(exc))
                    self._emit(f"     {intent.worker} error: {exc!r}")
                delta = len(self.exploration.findings) - before
                self._emit(f"     {intent.worker} done (+{delta} finding{'' if delta == 1 else 's'}, {len(self.exploration.findings)} total)")
                ran.add(intent.worker)
                self.budget.check_tokens(self.llm.token_estimate())

                # Watchdog: if the ECU was alive and has gone silent, stop.
                if self.config.safety.stop_on_unexpected_reset and self._was_alive:
                    if not self._check_liveness():
                        reason = "watchdog: ECU unresponsive (possible bus-off or crash)"
                        self._on_ecu_lost(ctx, intent.worker)
                        break
        except BudgetExceeded as exc:
            reason = str(exc)
            self.audit.append("decision", "run stopped by budget", reason=reason)

        self._verify(reason)
        result = self._result()
        result.workers_run = sorted(ran)
        result.stopped_reason = reason
        return result

    def _check_liveness(self) -> bool:
        """Is the ECU answering? A non-suppressed TesterPresent should reply."""
        try:
            positive, nrc, _ = self.uds.probe_service(bytes([0x3E, 0x00]))
            return positive or nrc is not None
        except Exception:
            return False

    def _on_ecu_lost(self, ctx: WorkerContext, worker_name: str) -> None:
        self._was_alive = False
        ev = self.evidence.add(
            f"ECU stopped answering after worker {worker_name}",
            request=bytes([0x3E, 0x00]),
            response=b"",
            worker="watchdog",
        )
        self.audit.append("decision", "watchdog halted run", worker=worker_name)
        ctx.finding(
            title="ECU became unresponsive during the run",
            severity="critical",
            detail=f"The ECU answered before but stopped after worker '{worker_name}'. "
                   "This can be a crash, a hang, or bus-off. The run was halted to avoid "
                   "leaving the ECU in a bad state. Reproduce from the frame log.",
            evidence_ids=[ev.id],
            r155_class="4.3.2 Communication channels used to conduct unauthorized manipulation",
            cwe="CWE-248",
        )

    def _verify(self, reason: str) -> None:
        ev_ok = self.evidence.verify()
        chain_ok, bad = self.audit.verify()
        # Mark high-value findings confirmed only when their evidence re-hashes.
        for f in self.exploration.findings:
            if f.evidence_ids and ev_ok:
                f.confirmed = True
        self._verified = ev_ok and chain_ok
        self.audit.append("note", "verifier pass", evidence_ok=ev_ok, audit_ok=chain_ok, first_bad=bad)

    _verified: bool = False
    _was_alive: bool = False
    _findings_at_stop: int = -1

    def _result(self) -> RunResult:
        return RunResult(
            config=self.config,
            assets=self.assets,
            exploration=self.exploration,
            evidence=self.evidence,
            frames=self.frames,
            audit=self.audit,
            coverage=self.coverage,
            verified=self._verified,
            findings_at_planner_stop=(
                self._findings_at_stop
                if self._findings_at_stop >= 0
                else len(self.exploration.findings)
            ),
        )
