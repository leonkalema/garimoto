"""ECU behaviour profiles for the virtual ECU.

A profile says which sessions exist, which DIDs read and write, which routines
run, which security levels exist and how their seed/key works, and which
services each session unlocks. The default profile is deliberately imperfect: it
has a weak security-access algorithm and a DID that should be locked but is not,
so the agent has something real to find.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SecurityLevel:
    level: int                      # request-seed sub-function (odd)
    seed: bytes                     # fixed seed for the sim
    algorithm: str                  # how key is derived, for the sim to check
    # Which session must be active for this level to be offered.
    required_session: int = 0x03
    requires_prior_level: int | None = None


@dataclass
class Did:
    did: int
    value: bytes
    readable_in: tuple[int, ...] = (0x01, 0x03)   # sessions that can read it
    writable_in: tuple[int, ...] = ()              # sessions that can write it
    write_requires_security: bool = True
    sensitive: bool = False                        # flagged if readable unlocked


@dataclass
class Routine:
    routine_id: int
    required_session: int = 0x03
    requires_security: bool = True
    effect: str = "benign"                         # benign | reset | actuator


@dataclass
class EcuProfile:
    name: str = "BenchECU"
    sessions: tuple[int, ...] = (0x01, 0x02, 0x03)
    security: list[SecurityLevel] = field(default_factory=list)
    dids: dict[int, Did] = field(default_factory=dict)
    routines: dict[int, Routine] = field(default_factory=dict)
    dtcs: list[tuple[int, int]] = field(default_factory=list)  # (dtc, status)
    # Services the ECU answers at all, by SID.
    supported_services: tuple[int, ...] = (
        0x10, 0x11, 0x14, 0x19, 0x22, 0x23, 0x27, 0x28, 0x29, 0x2E, 0x2F, 0x31,
        0x34, 0x35, 0x36, 0x37, 0x3E,
    )
    # Certificate-based Authentication service (UDS 0x29). Off by default, since
    # many current ECUs do not implement it. The handler gates on this flag.
    auth_service_present: bool = False
    # Planted weakness: memory readable without security access.
    memory_readable_unauthenticated: bool = True
    # Planted weakness: the flash download surface opens without security access
    # (only the programming session is required). A sound ECU requires both.
    flash_requires_security: bool = False
    # For watchdog testing: if set, the ECU stops responding once it receives a
    # request whose payload starts with these bytes, modelling a crash/bus-off.
    crash_trigger: bytes | None = None
    # IO control (0x2F): DIDs the ECU will let a tester drive, mapped to whether
    # that control needs security access. A planted weakness leaves one open.
    io_dids: dict = field(default_factory=lambda: {0x4101: False, 0x4001: True})
    # Communication control (0x28): can a tester silence the ECU on the bus, and
    # does it need security. Default weak: no security required.
    comm_control_requires_security: bool = False
    # Secure boot: when enforced, the ECU rejects an unsigned or tampered image
    # at transfer exit. A weak ECU accepts it.
    secure_boot_enforced: bool = True
    # Anti-rollback: when enforced, the ECU rejects a validly-signed image whose
    # version is older than what it runs.
    anti_rollback_enforced: bool = True
    current_sw_version: int = 5


# Sim-only firmware convention, so the virtual ECU can model signature validity
# and version without real crypto. A real ECU and real images do not use this.
SIM_FW_SIG_VALID = 0xA5


def sim_firmware_image(sig_valid: bool, version: int, payload: bytes = b"\x00\x00\x00\x00") -> bytes:
    """Build a sim firmware image: [sig marker][version hi][version lo][payload]."""
    marker = SIM_FW_SIG_VALID if sig_valid else 0x00
    return bytes([marker, (version >> 8) & 0xFF, version & 0xFF]) + payload


def default_profile() -> EcuProfile:
    """A bench ECU with a couple of planted weaknesses."""
    dids = {
        0xF190: Did(0xF190, b"WVWZZZ1KZAW000001", readable_in=(0x01, 0x03)),  # VIN
        0xF195: Did(0xF195, b"SWv1.4.2", readable_in=(0x01, 0x03)),
        0xF18C: Did(0xF18C, b"ECU-SN-0007", readable_in=(0x03,)),
        # Planted weakness: a key slot readable in the default session.
        0xF1A0: Did(
            0xF1A0,
            b"SECRET-CAL-KEY-7788",
            readable_in=(0x01, 0x03),
            sensitive=True,
        ),
        # A config DID writable in extended session, correctly behind security.
        0x0100: Did(
            0x0100,
            b"\x00\x01",
            readable_in=(0x01, 0x03),
            writable_in=(0x03,),
            write_requires_security=True,
        ),
        # Planted weakness: a writable DID that does not require security.
        0x0200: Did(
            0x0200,
            b"\x00",
            readable_in=(0x01, 0x03),
            writable_in=(0x03,),
            write_requires_security=False,
        ),
    }
    routines = {
        0x0203: Routine(0x0203, required_session=0x03, requires_security=True, effect="actuator"),
        0xFF00: Routine(0xFF00, required_session=0x02, requires_security=True, effect="reset"),
    }
    security = [
        # Weak: key is a simple transform of the seed. A real ECU should not do this.
        SecurityLevel(level=0x01, seed=b"\x11\x22\x33\x44", algorithm="xor55", required_session=0x03),
        # Stronger slot the sim will not yield (unknown algorithm to the agent).
        SecurityLevel(level=0x03, seed=b"\xAA\xBB\xCC\xDD", algorithm="proprietary", required_session=0x02),
        # A sound OEM-style algorithm: not a weak transform, so the built-in
        # checks cannot derive it. A supplied key provider (for example Zero)
        # can, which is what the key-provider hook exists to prove.
        SecurityLevel(level=0x05, seed=b"\x01\x02\x03\x04", algorithm="oem2", required_session=0x03),
    ]
    return EcuProfile(
        dids=dids,
        routines=routines,
        security=security,
        dtcs=[(0x010203, 0x2F), (0xC00100, 0x08)],
    )


def key_for_seed(algorithm: str, seed: bytes) -> bytes | None:
    """Reference key derivation for the sim's known algorithms.

    Returns None for algorithms the sim will not compute (treated as unknown).
    """
    if algorithm == "xor55":
        return bytes(b ^ 0x55 for b in seed)
    if algorithm == "add01":
        return bytes((b + 1) & 0xFF for b in seed)
    if algorithm == "oem2":
        # Rotate each byte left by one bit, then xor 0x5A. Not a textbook-weak
        # scheme, so only a provider that knows it can reproduce the key.
        return bytes((((b << 1) | (b >> 7)) & 0xFF) ^ 0x5A for b in seed)
    return None


# --------------------------------------------------------------------------
# JSON (de)serialization: an ECU profile as data, not code.
# Byte values are hex strings, or "ascii:..." for readable text, or a list of
# ints. Ids may be ints or "0x.." strings.
# --------------------------------------------------------------------------

def _as_int(v) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def _as_bytes(v) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, list):
        return bytes(v)
    s = str(v)
    if s.startswith("ascii:"):
        return s[6:].encode()
    return bytes.fromhex(s)


def _bytes_repr(b: bytes) -> str:
    # Readable when printable ASCII, else hex.
    if b and all(32 <= c < 127 for c in b):
        return "ascii:" + b.decode()
    return b.hex()


def profile_from_dict(d: dict) -> EcuProfile:
    sessions = tuple(_as_int(s) for s in d.get("sessions", (0x01, 0x02, 0x03)))
    services = d.get("supported_services")
    supported = tuple(_as_int(s) for s in services) if services is not None else EcuProfile.supported_services

    security = [
        SecurityLevel(
            level=_as_int(s["level"]),
            seed=_as_bytes(s["seed"]),
            algorithm=s["algorithm"],
            required_session=_as_int(s.get("required_session", 0x03)),
            requires_prior_level=(_as_int(s["requires_prior_level"]) if s.get("requires_prior_level") is not None else None),
        )
        for s in d.get("security", [])
    ]

    dids = {}
    for key, v in d.get("dids", {}).items():
        did = _as_int(key)
        dids[did] = Did(
            did=did,
            value=_as_bytes(v["value"]),
            readable_in=tuple(_as_int(x) for x in v.get("readable_in", (0x01, 0x03))),
            writable_in=tuple(_as_int(x) for x in v.get("writable_in", ())),
            write_requires_security=bool(v.get("write_requires_security", True)),
            sensitive=bool(v.get("sensitive", False)),
        )

    routines = {}
    for key, v in d.get("routines", {}).items():
        rid = _as_int(key)
        routines[rid] = Routine(
            routine_id=rid,
            required_session=_as_int(v.get("required_session", 0x03)),
            requires_security=bool(v.get("requires_security", True)),
            effect=v.get("effect", "benign"),
        )

    dtcs = [(_as_int(dtc), _as_int(status)) for dtc, status in d.get("dtcs", [])]

    prof = EcuProfile(
        name=d.get("name", "BenchECU"),
        sessions=sessions,
        security=security,
        dids=dids,
        routines=routines,
        dtcs=dtcs,
        supported_services=supported,
    )
    if "memory_readable_unauthenticated" in d:
        prof.memory_readable_unauthenticated = bool(d["memory_readable_unauthenticated"])
    if "flash_requires_security" in d:
        prof.flash_requires_security = bool(d["flash_requires_security"])
    if d.get("crash_trigger"):
        prof.crash_trigger = _as_bytes(d["crash_trigger"])
    return prof


def profile_to_dict(p: EcuProfile) -> dict:
    return {
        "name": p.name,
        "sessions": [f"0x{s:02X}" for s in p.sessions],
        "supported_services": [f"0x{s:02X}" for s in p.supported_services],
        "memory_readable_unauthenticated": p.memory_readable_unauthenticated,
        "flash_requires_security": p.flash_requires_security,
        "security": [
            {
                "level": f"0x{s.level:02X}",
                "seed": _bytes_repr(s.seed),
                "algorithm": s.algorithm,
                "required_session": f"0x{s.required_session:02X}",
            }
            for s in p.security
        ],
        "dids": {
            f"0x{did:04X}": {
                "value": _bytes_repr(e.value),
                "readable_in": [f"0x{x:02X}" for x in e.readable_in],
                "writable_in": [f"0x{x:02X}" for x in e.writable_in],
                "write_requires_security": e.write_requires_security,
                "sensitive": e.sensitive,
            }
            for did, e in p.dids.items()
        },
        "routines": {
            f"0x{rid:04X}": {
                "required_session": f"0x{r.required_session:02X}",
                "requires_security": r.requires_security,
                "effect": r.effect,
            }
            for rid, r in p.routines.items()
        },
        "dtcs": [[f"0x{dtc:06X}", status] for dtc, status in p.dtcs],
    }


def profile_from_file(path) -> EcuProfile:
    import json
    from pathlib import Path

    return profile_from_dict(json.loads(Path(path).read_text()))
