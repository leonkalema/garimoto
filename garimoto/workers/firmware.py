"""Firmware extraction worker (UDS 0x23), with a Ghidra handoff.

Pulls a memory region off the ECU with ReadMemoryByAddress, saves it as a dump,
and prepares a Ghidra headless command to reverse it. If memory comes back in
the default session with no security access, that is a data-extraction weakness:
the firmware and its secrets can be read straight off the bus.

Extraction here uses only reads (0x23), so it is not a flash-class action. The
RequestUpload (0x35) path, which some ECUs use for larger reads, stays behind
allow_flash and is not driven by this worker.
"""

from __future__ import annotations

from pathlib import Path

from ..analysis.ghidra import write_handoff, find_ghidra, run_headless
from ..knowledge import r155_for
from .base import Worker, WorkerContext, register

# The sim caps a single ReadMemoryByAddress at 32 bytes, so read in chunks.
CHUNK = 32


class FirmwareExtract(Worker):
    name = "firmware_extract"
    description = "Extract memory via 0x23, save a dump, and prepare a Ghidra handoff."

    def run(self, ctx: WorkerContext) -> None:
        fw = ctx.config.firmware
        base = fw.dump_address
        total = max(1, fw.dump_size)

        # Default session: a read here means unauthenticated extraction.
        ctx.uds.probe_service(bytes([0x10, 0x01]))

        data = bytearray()
        got_any = False
        offset = 0
        while offset < total:
            want = min(CHUNK, total - offset)
            addr = base + offset
            payload = bytes([0x23, 0x24]) + addr.to_bytes(4, "big") + want.to_bytes(2, "big")
            positive, nrc, resp = ctx.uds.probe_service(payload)
            if not positive:
                break
            chunk = resp  # resp already excludes the 0x63 sid (probe returns data after sid)
            if not chunk:
                break
            data.extend(chunk)
            got_any = True
            offset += len(chunk)
            if len(chunk) < want:
                break

        ctx.cover("firmware", "extract", "extracted" if got_any else "denied")

        if not got_any:
            ctx.exploration.add_fact(
                "Firmware not extractable via 0x23 in the default session.",
                parent=ctx.exploration.goal.id,
            )
            return

        # Save the dump under the run's output directory.
        out_dir = Path(ctx.config.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        dump_path = Path(fw.dump_path) if fw.dump_path else (out_dir / "firmware.bin")
        dump_path.write_bytes(bytes(data))

        ev = ctx.evidence.add(
            f"extracted {len(data)} bytes from 0x{base:08X} via 0x23 (default session)",
            request=bytes([0x23]),
            response=bytes(data[:32]),
            worker=self.name,
        )
        ctx.assets.upsert(
            "firmware", "firmware:dump",
            label=f"firmware dump {len(data)} bytes", path=str(dump_path),
        )

        # Prepare the Ghidra handoff.
        if ctx.config.firmware.run_ghidra:
            handoff = run_headless(dump_path, out_dir, fw.ghidra_processor)
        else:
            handoff = write_handoff(dump_path, out_dir, fw.ghidra_processor)
        ghidra_found = find_ghidra() is not None

        ctx.exploration.add_fact(
            f"Firmware dumped to {dump_path} ({len(data)} bytes). "
            f"Ghidra handoff ready at {handoff['script']} "
            f"(processor {handoff['processor']}; Ghidra "
            + ("found" if ghidra_found else "not found, set GHIDRA_INSTALL_DIR") + ").",
            parent=ctx.exploration.goal.id,
            anchors=[ev.id],
        )

        ctx.finding(
            title="Firmware extractable without authentication",
            severity="high",
            detail=f"{len(data)} bytes of memory read from 0x{base:08X} in the default "
                   "session with no security access. The firmware and any embedded keys or "
                   f"calibration can be pulled off the bus. Dump saved to {dump_path.name}. "
                   "A Ghidra headless command is prepared under ghidra/analyze.sh.",
            asset_keys=["firmware:dump"],
            evidence_ids=[ev.id],
            r155_class=r155_for("firmware_extract") or "7.1 Extraction of vehicle data or code",
            cwe="CWE-200",
        )


register(FirmwareExtract())
