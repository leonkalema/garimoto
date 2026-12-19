"""Run configuration for GariMoto.

A Config says what to test, how to reach it, and how hard to push. It is loaded
from a JSON file or built in code. Nothing here reaches a real bus on its own.
The safety fields default to the careful setting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class TargetConfig:
    """One ECU target on a bus."""

    name: str = "ecu"
    # Transport backend: "virtual" (built-in sim, no hardware),
    # "socketcan" (real CAN, needs the hardware extra), or "doip".
    transport: str = "virtual"
    # CAN addressing. Request and response arbitration IDs for ISO-TP.
    tx_id: int = 0x7E0
    rx_id: int = 0x7E8
    extended_addressing: bool = False
    # SocketCAN channel, used only when transport == "socketcan".
    channel: str = "vcan0"
    # DoIP target, used only when transport == "doip".
    doip_host: str = ""
    doip_logical_address: int = 0x0E00
    # Optional ECU profile JSON for the virtual transport. Lets a sim target and
    # its OEM maps live in a file instead of code.
    profile_path: str = ""

    def validate(self) -> None:
        if self.transport not in ("virtual", "socketcan", "doip"):
            raise ValueError(f"unknown transport: {self.transport}")
        for n in (self.tx_id, self.rx_id):
            if not (0 <= n <= 0x1FFFFFFF):
                raise ValueError(f"arbitration id out of range: {hex(n)}")


@dataclass
class SafetyConfig:
    """The brakes. Defaults are the careful ones."""

    # The agent refuses to run until the operator confirms the target is on a
    # bench or isolated lab bus, not a live vehicle.
    bench_confirmed: bool = False
    # Dry run shows every frame it would send without sending it.
    dry_run: bool = False
    # Write, reset and flash actions each need an explicit confirm.
    allow_writes: bool = False
    allow_ecu_reset: bool = False
    allow_flash: bool = False
    # Stop the run if the ECU resets unexpectedly or the bus goes bus-off.
    stop_on_unexpected_reset: bool = True
    # Seed/key brute force budget. Zero means no brute force.
    secaccess_brute_budget: int = 0


@dataclass
class BudgetConfig:
    """Keeps a run bounded."""

    max_turns: int = 40
    max_llm_tokens: int = 200_000
    request_rate_per_sec: float = 20.0
    # Per-request response timeout. Real ECUs answer in well under a second; a
    # value this size keeps a no-response probe from stalling the whole run.
    per_worker_timeout_sec: float = 2.0
    # Shorter timeout for presence probes, where no answer is a normal outcome.
    probe_timeout_sec: float = 0.5


@dataclass
class FirmwareConfig:
    """Images for the secure-boot tests. Optional.

    On a real bench these are paths to firmware files you supply: a tampered or
    unsigned image, and a validly-signed but older image. On the virtual
    transport the workers synthesize sim images, so these can stay empty.
    """

    tampered_image: str = ""
    older_image: str = ""
    valid_image: str = ""
    # Firmware extraction (ReadMemoryByAddress). Where to read and where to save.
    dump_address: int = 0x00000000
    dump_size: int = 256
    dump_path: str = ""              # default: <output_dir>/firmware.bin
    # Ghidra handoff. Processor defaults to TriCore (Aurix TC3xx class).
    ghidra_processor: str = "TriCore:LE:32:default"
    run_ghidra: bool = False         # if true and Ghidra is found, run it


@dataclass
class LLMConfig:
    """Which planner drives the run.

    provider "deterministic" needs no key and runs offline. It walks a fixed
    strategy. The real providers need their extra and an API key in the
    environment (ANTHROPIC_API_KEY or OPENAI_API_KEY), or a local Ollama.
    """

    provider: str = "deterministic"  # deterministic | anthropic | openai | ollama
    model: str = ""
    planner_model: str = ""
    worker_model: str = ""
    ollama_host: str = "http://localhost:11434"
    temperature: float = 0.0


@dataclass
class Config:
    goal: str = "Enumerate the ECU attack surface and report findings."
    target: TargetConfig = field(default_factory=TargetConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    firmware: FirmwareConfig = field(default_factory=FirmwareConfig)
    # Workers the agent is allowed to call. Empty means all registered ones.
    enabled_workers: list[str] = field(default_factory=list)
    # Optional seed-to-key provider, as "module:attr" or "/path/file.py:attr".
    # Lets your own algorithm (for example Zero) get past OEM security access.
    key_provider: str = ""
    output_dir: str = "garimoto-run"

    def validate(self) -> None:
        self.target.validate()

    # ------- serialization -------

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Config":
        return cls(
            goal=d.get("goal", Config.goal),
            target=TargetConfig(**d.get("target", {})),
            safety=SafetyConfig(**d.get("safety", {})),
            budget=BudgetConfig(**d.get("budget", {})),
            llm=LLMConfig(**d.get("llm", {})),
            firmware=FirmwareConfig(**d.get("firmware", {})),
            enabled_workers=list(d.get("enabled_workers", [])),
            key_provider=d.get("key_provider", ""),
            output_dir=d.get("output_dir", "garimoto-run"),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Config":
        data = json.loads(Path(path).read_text())
        return cls.from_dict(data)

    @classmethod
    def example(cls) -> "Config":
        c = cls(
            goal="Find reachable UDS services and weak security access on the bench ECU.",
        )
        c.safety.bench_confirmed = False
        return c
