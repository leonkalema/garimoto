"""Run GariMoto against the built-in virtual ECU and print a short summary.

    python examples/demo_scan.py

No hardware, no API key. This is the fastest way to see the whole pipeline work.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Make the demo runnable straight from the repo, without pip install.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from garimoto.config import Config
from garimoto.runner import run_against_sim
from garimoto.report import write_reports


def main() -> None:
    cfg = Config.example()
    cfg.safety.bench_confirmed = True  # the sim is a safe target
    cfg.output_dir = "demo-run"

    result = run_against_sim(cfg)

    print(result.summary())
    print("Workers run:", ", ".join(result.workers_run))
    print()
    for f in sorted(result.exploration.findings, key=lambda x: x.severity):
        print(f"  [{f.severity:8}] {f.title}")
        if f.r155_class:
            print(f"             R155: {f.r155_class}")

    paths = write_reports(result, cfg.output_dir)
    print("\nReports:")
    for kind, path in paths.items():
        print(f"  {kind:7} {path}")


if __name__ == "__main__":
    main()
