"""Security access worker (UDS 0x27).

Requests a seed, checks it for weak patterns (constant seed, low entropy), then
tries a set of textbook-weak seed-to-key transforms. If any transform unlocks
the ECU, that is a critical finding: the security algorithm is guessable without
the OEM secret. A real OEM algorithm stays unknown and nothing unlocks, which is
the correct result for a sound ECU.

This worker asks the safety gate before sending any key, and honours the
secaccess brute budget. It never brute forces a key space, it only tries known
weak schemes plus the configured small budget.
"""

from __future__ import annotations

from ..knowledge import r155_for, SEED_KEY_CANDIDATES, constant_seed, low_entropy_seed
from ..protocol import uds
from ..protocol.uds import NegativeResponse
from ..safety.interlocks import SECACCESS
from ..transport.base import TransportTimeout
from .base import Worker, WorkerContext, register

# Session to try before security access. Many ECUs gate 0x27 behind extended.
PRE_SESSIONS = [0x03, 0x02, 0x01]
# Security levels to probe (odd sub-functions request a seed).
LEVELS = [0x01, 0x03, 0x05, 0x07]


class SecurityAccess(Worker):
    name = "security_access"
    description = "Probe UDS security access for weak seed/key handling."

    def run(self, ctx: WorkerContext) -> None:
        gate = ctx.safety
        ok, reason = gate.allows(SECACCESS)
        if not ok:
            ctx.exploration.add_fact(
                f"Security access probing skipped: {reason}.",
                parent=ctx.exploration.goal.id,
            )
            return

        # Load the optional key provider (for example Zero) once per run.
        self._provider = None
        spec = ctx.config.key_provider
        if spec:
            try:
                from ..keyprovider import load_key_provider

                self._provider = load_key_provider(spec)
                ctx.audit.append("note", f"key provider loaded: {spec}")
            except Exception as exc:
                ctx.exploration.add_fact(
                    f"Key provider '{spec}' failed to load: {exc}.",
                    parent=ctx.exploration.goal.id,
                )

        for level in LEVELS:
            self._probe_level(ctx, level)

    def _enter_best_session(self, ctx: WorkerContext) -> None:
        for sess in PRE_SESSIONS:
            positive, _, _ = ctx.uds.probe_service(bytes([0x10, sess]))
            if positive and sess != 0x01:
                return

    def _probe_level(self, ctx: WorkerContext, level: int) -> None:
        self._enter_best_session(ctx)
        try:
            seed1 = ctx.uds.security_access_request_seed(level)
        except (NegativeResponse, TransportTimeout):
            return
        if not seed1:
            return

        ev_seed = ctx.evidence.add(
            f"security access level 0x{level:02X} seed request",
            request=bytes([0x27, level]),
            response=bytes([0x67, level]) + seed1,
            worker=self.name,
        )
        ctx.assets.upsert("seclevel", f"seclevel:0x{level:02X}", label=f"level 0x{level:02X}", seed=seed1.hex())
        ctx.cover("security_levels", f"0x{level:02X}", "present")

        # Second seed to check for a constant seed.
        self._enter_best_session(ctx)
        try:
            seed2 = ctx.uds.security_access_request_seed(level)
        except (NegativeResponse, TransportTimeout):
            seed2 = b""

        if low_entropy_seed(seed1):
            ctx.finding(
                title=f"Low-entropy security access seed (level 0x{level:02X})",
                severity="medium",
                detail=f"Seed {seed1.hex()} has little variation. A predictable seed "
                       "weakens the whole seed/key exchange.",
                asset_keys=[f"seclevel:0x{level:02X}"],
                evidence_ids=[ev_seed.id],
                r155_class=r155_for(self.name),
                cwe="CWE-331",
            )
        if seed2 and constant_seed(seed1, seed2):
            ctx.finding(
                title=f"Constant security access seed (level 0x{level:02X})",
                severity="high",
                detail="The ECU returned the same seed on two requests. A fixed seed "
                       "lets a captured key be replayed.",
                asset_keys=[f"seclevel:0x{level:02X}"],
                evidence_ids=[ev_seed.id],
                r155_class=r155_for(self.name),
                cwe="CWE-330",
            )

        # Try known-weak transforms as keys.
        gate = ctx.safety
        tried = 0
        for scheme, transform in SEED_KEY_CANDIDATES.items():
            self._enter_best_session(ctx)
            try:
                fresh_seed = ctx.uds.security_access_request_seed(level)
            except (NegativeResponse, TransportTimeout):
                return
            if not fresh_seed:
                return
            key = transform(fresh_seed)
            gate.check(SECACCESS)
            try:
                resp = ctx.uds.security_access_send_key(level, key)
            except NegativeResponse:
                continue
            except TransportTimeout:
                continue
            # Unlock succeeded.
            ev_key = ctx.evidence.add(
                f"security access level 0x{level:02X} unlocked via '{scheme}'",
                request=bytes([0x27, level + 1]) + key,
                response=resp.raw,
                worker=self.name,
            )
            ctx.finding(
                title=f"Guessable security access algorithm (level 0x{level:02X})",
                severity="critical",
                detail=f"The ECU unlocked with a known weak transform: {scheme}. "
                       f"Seed {fresh_seed.hex()} -> key {key.hex()}. The seed/key "
                       "algorithm can be derived without the OEM secret.",
                asset_keys=[f"seclevel:0x{level:02X}"],
                evidence_ids=[ev_seed.id, ev_key.id],
                r155_class=r155_for(self.name),
                cwe="CWE-1391",
            )
            ctx.exploration.add_fact(
                f"Level 0x{level:02X} unlocked with weak scheme '{scheme}'.",
                parent=ctx.exploration.goal.id,
                anchors=[ev_key.id],
            )
            ctx.cover("security_levels", f"0x{level:02X}", "weak")
            return

        # A supplied key provider (for example Zero) can derive a sound OEM key.
        # Unlocking this way is legitimate access, not a weakness. It is recorded
        # so the report shows the access was gained and what it reached.
        provider = getattr(self, "_provider", None)
        if provider is not None:
            self._enter_best_session(ctx)
            try:
                fresh_seed = ctx.uds.security_access_request_seed(level)
            except (NegativeResponse, TransportTimeout):
                fresh_seed = b""
            if fresh_seed:
                try:
                    key = provider.derive_key(level, fresh_seed)
                except Exception:
                    key = None
                if key:
                    ctx.safety.check(SECACCESS)
                    try:
                        resp = ctx.uds.security_access_send_key(level, key)
                        ev = ctx.evidence.add(
                            f"security access level 0x{level:02X} unlocked via key provider",
                            request=bytes([0x27, level + 1]) + key,
                            response=resp.raw,
                            worker=self.name,
                        )
                        ctx.assets.upsert(
                            "seclevel", f"seclevel:0x{level:02X}",
                            label=f"level 0x{level:02X}", unlocked_by="provider",
                        )
                        ctx.exploration.add_fact(
                            f"Level 0x{level:02X} unlocked with the supplied key provider. "
                            "Access gained for gated testing.",
                            parent=ctx.exploration.goal.id,
                            anchors=[ev.id],
                        )
                        ctx.cover("security_levels", f"0x{level:02X}", "unlocked-by-provider")
                        return
                    except (NegativeResponse, TransportTimeout):
                        pass

        # Reached only if nothing unlocked this level.
        ctx.cover("security_levels", f"0x{level:02X}", "sound")

        # Optional small brute budget, known schemes exhausted.
        budget = ctx.config.safety.secaccess_brute_budget
        if budget > 0:
            ctx.exploration.add_fact(
                f"Known weak schemes did not unlock level 0x{level:02X}. "
                f"Brute budget {budget} available but no key space defined for a safe guess.",
                parent=ctx.exploration.goal.id,
            )


register(SecurityAccess())
