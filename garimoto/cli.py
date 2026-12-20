"""GariMoto command line.

Commands:
  garimoto init [path]        write an example config file
  garimoto scan [config]      run the agent against the target and write reports
  garimoto workers            list registered workers
  garimoto version

With no config file, scan runs against the built-in virtual ECU so you can see
the whole pipeline work without hardware. Point it at a config with a socketcan
or doip transport for a real bench.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, banner
from .config import Config
from .runner import run
from .report import write_reports
from .workers import registry


def _cmd_init(args) -> int:
    path = Path(args.path or "garimoto.json")
    if path.exists() and not args.force:
        print(f"{path} exists. Use --force to overwrite.")
        return 1
    cfg = Config.example()
    path.write_text(cfg.to_json())
    print(f"Wrote example config to {path}")
    print("Edit it, set safety.bench_confirmed true for your own isolated target, then:")
    print(f"  garimoto scan {path}")
    return 0


def _cmd_workers(args) -> int:
    for name, worker in sorted(registry().items()):
        print(f"  {name:24} {worker.description}")
    return 0


def _cmd_scan(args) -> int:
    from .report import meets_threshold

    # In CI mode, --fail-on defaults to "high" so the pipeline fails on a real issue.
    fail_on = args.fail_on
    if args.ci and fail_on == "none":
        fail_on = "high"
    quiet = args.ci or args.quiet

    if args.config:
        cfg = Config.from_file(args.config)
    else:
        cfg = Config.example()
        cfg.safety.bench_confirmed = True  # the built-in sim is a safe target
        if not quiet:
            print("No config given. Running against the built-in virtual ECU.\n")

    if args.bench:
        cfg.safety.bench_confirmed = True
    if args.dry_run:
        cfg.safety.dry_run = True
    if args.output:
        cfg.output_dir = args.output

    if not quiet:
        print(banner())
    print(f"Target: {cfg.target.name} ({cfg.target.transport})")
    print(f"Goal:   {cfg.goal}")
    print(f"Planner: {cfg.llm.provider}\n")

    def _progress(msg):
        print(msg, flush=True)

    result = run(cfg, progress=None if quiet else _progress)

    if result.stopped_reason and not result.workers_run:
        print(f"Run did not proceed: {result.stopped_reason}")
        if "bench" in result.stopped_reason:
            print("Pass --bench only for a target you own and have isolated, or set "
                  "safety.bench_confirmed true in the config.")
        return 2

    print(result.summary())
    print(f"Workers run: {', '.join(result.workers_run)}")
    print()
    for f in sorted(result.exploration.findings, key=lambda x: x.severity):
        mark = "*" if f.severity in ("critical", "high") else " "
        print(f" {mark} [{f.severity:8}] {f.title}")

    cov = result.coverage.to_dict()
    if not quiet and (cov["matrix"] or cov["skipped"]):
        print("\nCoverage (what was actually tested, not just which workers ran)")
        for cat, info in sorted(cov["matrix"].items()):
            by = ", ".join(f"{k} {v}" for k, v in sorted(info["by_result"].items()))
            print(f"  {cat:16} tested {info['tested']:>2}  ({by})")
        for cat, reason in sorted(cov["skipped"].items()):
            print(f"  {cat:16} not tested  ({reason})")

    paths = write_reports(result, cfg.output_dir)
    print(f"\nReports written to {cfg.output_dir}/")
    for kind, p in paths.items():
        print(f"  {kind:7} {p}")

    # CI gating: exit 1 when findings reach the fail-on threshold.
    if fail_on != "none" and meets_threshold(result, fail_on):
        print(f"\nCI: findings at or above '{fail_on}'. Failing the run (exit 1).")
        return 1
    if fail_on != "none":
        print(f"\nCI: no findings at or above '{fail_on}'. Passing (exit 0).")
    return 0


def _cmd_sim_profile(args) -> int:
    import json
    from .sim.profiles import default_profile, profile_to_dict

    path = Path(args.path or "ecu-profile.json")
    if path.exists() and not args.force:
        print(f"{path} exists. Use --force to overwrite.")
        return 1
    path.write_text(json.dumps(profile_to_dict(default_profile(), full=args.full), indent=2))
    scope = "full" if args.full else "common"
    print(f"Wrote an editable ECU profile ({scope} fields) to {path}")
    print("Edit it, then point a config's target.profile_path at it to use it as the sim target.")
    return 0


def _cmd_jtag(args) -> int:
    from .analysis.openocd import write_handoff

    out = args.output or "garimoto-jtag"
    handoff = write_handoff(out)
    print("JTAG/SWD is a chip-level debug interface, not the CAN bus.")
    print("This writes an OpenOCD handoff you run on a bench with a debug probe.\n")
    for k, v in handoff.items():
        print(f"  {k:14} {v}")
    print("\nEdit the config for your probe and target, then run:")
    print(f"  {handoff['runner']}")
    if not handoff["openocd_found"]:
        print("\nOpenOCD was not found on PATH. Install it or set OPENOCD.")
    return 0


def _cmd_glitch(args) -> int:
    from .glitch import MockGlitcher, GlitchCampaign, sweep

    print("Glitch campaign. GariMoto arms and fires; a connected glitcher does the fault.")
    print("This demo runs the sweep against a simulated vulnerable check, no hardware.\n")

    # A simulated ECU check that only passes when a fault lands in a window.
    glitcher = MockGlitcher(vulnerable_ext_offset=range(40, 45), vulnerable_width=range(7, 9))

    def attempt() -> bool:
        # On real hardware this would: send the UDS key, read the response.
        # Here the simulated check passes only if the fault landed.
        return glitcher.fault_lands()

    grid = sweep(ext_offsets=range(0, 60, 5), widths=range(1, 12))
    campaign = GlitchCampaign(glitcher, attempt)
    result = campaign.run(grid)

    print(f"swept {len(result.attempts)} parameter sets")
    print(result.summary())
    if result.found:
        print(f"winning params: {result.winner.label()}")
    print("\nTo run for real: wire a ChipWhisperer, use ChipWhispererGlitcher, and make")
    print("attempt() send the UDS key or transfer-exit so the ECU op pulls the trigger.")
    return 0


def _cmd_version(args) -> int:
    print(f"GariMoto {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="garimoto", description="Autonomous automotive pentest agent. Bench use only.")
    sub = p.add_subparsers(dest="command")

    pi = sub.add_parser("init", help="write an example config file")
    pi.add_argument("path", nargs="?", help="where to write the config")
    pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=_cmd_init)

    ps = sub.add_parser("scan", help="run the agent against the target")
    ps.add_argument("config", nargs="?", help="config JSON (omit to use the virtual ECU)")
    ps.add_argument("--bench", action="store_true", help="confirm the target is an isolated bench")
    ps.add_argument("--dry-run", action="store_true", help="block state-changing actions")
    ps.add_argument("--output", help="output directory for reports")
    ps.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "none"],
        default="none",
        help="exit 1 when a finding reaches this severity (for CI). Default none.",
    )
    ps.add_argument("--ci", action="store_true",
                    help="CI mode: quiet output and fail-on high unless --fail-on is set")
    ps.add_argument("--quiet", action="store_true", help="suppress the banner and intro lines")
    ps.set_defaults(func=_cmd_scan)

    pw = sub.add_parser("workers", help="list registered workers")
    pw.set_defaults(func=_cmd_workers)

    pp = sub.add_parser("sim-profile", help="write an editable ECU profile JSON")
    pp.add_argument("path", nargs="?", help="where to write the profile")
    pp.add_argument("--force", action="store_true")
    pp.add_argument("--full", action="store_true",
                    help="write every field, including secure-boot, rollback, IO and comm")
    pp.set_defaults(func=_cmd_sim_profile)

    pj = sub.add_parser("jtag", help="write an OpenOCD JTAG/SWD handoff for a bench probe")
    pj.add_argument("--output", help="output directory for the handoff")
    pj.set_defaults(func=_cmd_jtag)

    pg = sub.add_parser("glitch", help="run a glitch-campaign parameter sweep (demo)")
    pg.set_defaults(func=_cmd_glitch)

    pv = sub.add_parser("version", help="print version")
    pv.set_defaults(func=_cmd_version)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
