"""Secure-boot tests from the diagnostic side (UDS 0x34/0x36/0x37).

Two checks that probe secure boot without any hardware attack:

- tamper acceptance: push an unsigned or modified image through the update flow
  and see whether the ECU installs it. A sound ECU verifies the signature at
  transfer exit and rejects. One that installs it has no enforced secure boot.

- anti-rollback: push a validly-signed but older image and see whether the ECU
  accepts a downgrade. Accepting it means no rollback protection (UN R156).

These reveal a broken secure boot. They do not defeat a sound one. Both drive a
real firmware download, so they are flash-class actions: they run only when
safety.allow_flash is set, and on a real ECU a successful install means you just
flashed that image. Use images and a target you own, on a bench.
"""

from __future__ import annotations

from pathlib import Path

from ..knowledge import r155_for
from ..safety.interlocks import FLASH, SECACCESS
from ..sim.profiles import sim_firmware_image
from .base import Worker, WorkerContext, register


def _request_download(size: int) -> bytes:
    return bytes([0x34, 0x00, 0x44]) + (0).to_bytes(4, "big") + size.to_bytes(4, "big")


def _maybe_unlock(ctx: WorkerContext) -> None:
    """Best-effort security access via the key provider, if one is configured."""
    spec = ctx.config.key_provider
    if not spec:
        return
    try:
        from ..keyprovider import load_key_provider

        provider = load_key_provider(spec)
    except Exception:
        return
    if provider is None:
        return
    for level in (0x01, 0x03, 0x05):
        try:
            seed = ctx.uds.security_access_request_seed(level)
        except Exception:
            continue
        if not seed:
            continue
        try:
            key = provider.derive_key(level, seed)
        except Exception:
            key = None
        if not key:
            continue
        try:
            ctx.safety.check(SECACCESS)
            ctx.uds.security_access_send_key(level, key)
            return
        except Exception:
            continue


def _drive_update(ctx: WorkerContext, image: bytes) -> tuple[str, int | None]:
    """Run RequestDownload, TransferData, RequestTransferExit with one image.

    Returns ("accepted" | "rejected" | "unreachable", nrc). "accepted" means the
    ECU installed the image. On a real ECU that is a real flash.
    """
    entered, _, _ = ctx.uds.probe_service(bytes([0x10, 0x02]))  # programming session
    if not entered:
        return "unreachable", None
    _maybe_unlock(ctx)

    ctx.safety.check(FLASH)
    pos, nrc, _ = ctx.uds.probe_service(_request_download(len(image)))
    if not pos:
        return "rejected", nrc  # download refused up front
    pos, nrc, _ = ctx.uds.probe_service(bytes([0x36, 0x01]) + image)
    if not pos:
        return "rejected", nrc
    pos, nrc, _ = ctx.uds.probe_service(bytes([0x37]))
    return ("accepted" if pos else "rejected"), nrc


def _resolve_image(ctx: WorkerContext, path: str, *, sig_valid: bool, version: int) -> bytes | None:
    if path:
        p = Path(path).expanduser()
        if not p.exists():
            return None
        return p.read_bytes()
    if ctx.config.target.transport == "virtual":
        return sim_firmware_image(sig_valid=sig_valid, version=version)
    return None  # real hardware with no image supplied


class SecureBootTamper(Worker):
    name = "secure_boot_tamper"
    description = "Push an unsigned/tampered image through the update flow; flag if installed."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(FLASH)
        if not ok:
            ctx.cover_skip("secure_boot", reason)
            ctx.exploration.add_fact(
                f"Secure-boot tamper test skipped: {reason}. Enable safety.allow_flash.",
                parent=ctx.exploration.goal.id,
            )
            return
        # A tampered image: invalid signature, a current-or-newer version so the
        # only reason to reject is the signature, not rollback.
        image = _resolve_image(ctx, ctx.config.firmware.tampered_image, sig_valid=False, version=99)
        if image is None:
            ctx.exploration.add_fact(
                "Secure-boot tamper test needs a tampered image "
                "(firmware.tampered_image) on real hardware.",
                parent=ctx.exploration.goal.id,
            )
            return

        outcome, nrc = _drive_update(ctx, image)
        ev = ctx.evidence.add(
            f"update flow with an unsigned/tampered image -> {outcome}",
            request=bytes([0x34]) + image,
            response=bytes([0x77]) if outcome == "accepted" else bytes([0x7F, 0x37, nrc or 0]),
            worker=self.name,
        )
        ctx.cover("secure_boot", "tamper", outcome)
        if outcome == "accepted":
            ctx.finding(
                title="Unsigned/tampered firmware accepted (secure boot not enforced)",
                severity="critical",
                detail="The ECU installed an image that is not validly signed. Secure boot "
                       "is not enforcing signature verification at transfer exit. An attacker "
                       "with diagnostic access can flash arbitrary firmware.",
                asset_keys=["flash:0x34"],
                evidence_ids=[ev.id],
                r155_class=r155_for("secure_boot_tamper") or "16.2 Software manipulation via diagnostic services",
                cwe="CWE-347",
            )
        elif outcome == "rejected":
            ctx.exploration.add_fact(
                "Secure boot rejected the tampered image (good).",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )


class AntiRollback(Worker):
    name = "anti_rollback"
    description = "Push a validly-signed older image; flag if the ECU accepts a downgrade."

    def run(self, ctx: WorkerContext) -> None:
        ok, reason = ctx.safety.allows(FLASH)
        if not ok:
            ctx.cover_skip("anti_rollback", reason)
            ctx.exploration.add_fact(
                f"Anti-rollback test skipped: {reason}. Enable safety.allow_flash.",
                parent=ctx.exploration.goal.id,
            )
            return
        # A validly-signed but older image.
        image = _resolve_image(ctx, ctx.config.firmware.older_image, sig_valid=True, version=1)
        if image is None:
            ctx.exploration.add_fact(
                "Anti-rollback test needs a validly-signed older image "
                "(firmware.older_image) on real hardware.",
                parent=ctx.exploration.goal.id,
            )
            return

        outcome, nrc = _drive_update(ctx, image)
        ev = ctx.evidence.add(
            f"update flow with a validly-signed older image -> {outcome}",
            request=bytes([0x34]) + image,
            response=bytes([0x77]) if outcome == "accepted" else bytes([0x7F, 0x37, nrc or 0]),
            worker=self.name,
        )
        ctx.cover("anti_rollback", "downgrade", outcome)
        if outcome == "accepted":
            ctx.finding(
                title="Firmware downgrade accepted (no anti-rollback)",
                severity="high",
                detail="The ECU installed a validly-signed but older image. With no rollback "
                       "protection, an attacker can downgrade to a version with known "
                       "vulnerabilities. See UN R156 software update management.",
                asset_keys=["flash:0x34"],
                evidence_ids=[ev.id],
                r155_class=r155_for("anti_rollback") or "16.2 Software manipulation via diagnostic services",
                cwe="CWE-1329",
            )
        elif outcome == "rejected":
            ctx.exploration.add_fact(
                "ECU rejected the downgrade (anti-rollback holds).",
                parent=ctx.exploration.goal.id,
                anchors=[ev.id],
            )


register(SecureBootTamper())
register(AntiRollback())
