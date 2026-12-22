"""ECU behaviour profiles for the virtual ECU.

A profile says which sessions exist, which DIDs read and write, which routines
run, which security levels exist and how their seed/key works, and which
services each session unlocks. The default profile is deliberately imperfect: it
has a weak security-access algorithm and a DID that should be locked but is not,
so the agent has something real to find.
"""

from __future__ import annotations

from ..knowledge.seedkey import FW_SKTV_MARKER, FW_SKTV_ADDR, FW_SKTV_SEED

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
    # ISO-TP receiver model. max_isotp_rx None means no limit (PQC-ready).
    # isotp_extended True means the receiver understands 32-bit extended length.
    max_isotp_rx: int | None = None
    isotp_extended: bool = True
    # Security-access lockout: fail this many key attempts and the level locks,
    # answering further seed and key requests with requiredTimeDelayNotExpired
    # until a reset. None means no lockout is modelled.
    secaccess_max_attempts: int | None = None


# Sim-only firmware convention, so the virtual ECU can model signature validity
# and version without real crypto. A real ECU and real images do not use this.
SIM_FW_SIG_VALID = 0xA5

# A per-ECU secret pad used by the "xor_secret" weak algorithm.
_SECACCESS_SECRET = bytes([0x9C, 0x3B, 0xE7, 0x41])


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
        # Rotate each byte left by one bit, then xor 0x5A. A weak scheme: it
        # lives in the attack library, so the tool can and should crack it.
        return bytes((((b << 1) | (b >> 7)) & 0xFF) ^ 0x5A for b in seed)
    if algorithm == "xor_secret":
        # Seed xored with a per-ECU secret pad. The blind library cannot guess
        # the pad, but one recovered seed-key pair reveals it. Weak, not sound.
        return bytes(seed[i] ^ _SECACCESS_SECRET[i % len(_SECACCESS_SECRET)] for i in range(len(seed)))
    if algorithm == "hmac256":
        # A real keyed MAC with a secret the attacker does not have. High
        # entropy, no linear relation across pairs. Not derivable from the bus.
        import hmac, hashlib
        return hmac.new(b"garimoto-sim-ecu-secret-v1", seed, hashlib.sha256).digest()[:len(seed)]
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


PROFILE_SCHEMA_VERSION = "1"


class ProfileError(ValueError):
    # A profile could not be loaded: bad shape, unknown field, or wrong version.
    pass


# Secure defaults: a weakness flag omitted from a profile takes the SAFE value,
# so you never create a weak ECU by forgetting a field. Opt into a weakness.
_SECURE_FLAG_DEFAULTS = {
    "memory_readable_unauthenticated": False,
    "flash_requires_security": True,
    "comm_control_requires_security": True,
    "secure_boot_enforced": True,
    "anti_rollback_enforced": True,
    "auth_service_present": False,
    "isotp_extended": True,
}

# Keys that are execution permissions. They belong in the config's safety
# section and must never appear in an ECU profile. Loading a profile describes
# ECU behaviour; it never grants permission to act on real hardware.
_PERMISSION_KEYS = {"allow_writes", "allow_flash", "allow_ecu_reset", "dry_run", "bench_confirmed"}

_TOP_LEVEL_KEYS = {
    "version", "name", "sessions", "supported_services", "security", "dids",
    "routines", "dtcs", "crash_trigger", "io_dids", "current_sw_version",
    "max_isotp_rx", "secaccess_max_attempts",
} | set(_SECURE_FLAG_DEFAULTS)

_SECURITY_KEYS = {"level", "seed", "algorithm", "required_session", "requires_prior_level"}
_DID_KEYS = {"value", "readable_in", "writable_in", "write_requires_security", "sensitive"}
_ROUTINE_KEYS = {"required_session", "requires_security", "effect"}


def profile_from_dict(d: dict) -> EcuProfile:
    if not isinstance(d, dict):
        raise ProfileError("profile must be a JSON object")

    version = str(d.get("version", PROFILE_SCHEMA_VERSION))
    if version not in ("1", "1.0"):
        raise ProfileError(f"unsupported profile version {version!r}; this build supports version 1")

    for k in d:
        if k in _PERMISSION_KEYS:
            raise ProfileError(
                f"{k!r} is an execution permission, not an ECU property. "
                "Set it in the config's safety section, never in a profile."
            )
        if k not in _TOP_LEVEL_KEYS:
            raise ProfileError(f"unknown field {k!r} in profile; allowed fields: {sorted(_TOP_LEVEL_KEYS)}")

    try:
        sessions = tuple(_as_int(s) for s in d.get("sessions", (0x01, 0x02, 0x03)))
    except Exception as e:
        raise ProfileError(f"sessions: {e}")

    services = d.get("supported_services")
    try:
        supported = tuple(_as_int(s) for s in services) if services is not None else EcuProfile.supported_services
    except Exception as e:
        raise ProfileError(f"supported_services: {e}")

    security = []
    for i, sdef in enumerate(d.get("security", [])):
        if not isinstance(sdef, dict):
            raise ProfileError(f"security[{i}] must be an object")
        bad = set(sdef) - _SECURITY_KEYS
        if bad:
            raise ProfileError(f"security[{i}]: unknown field(s) {sorted(bad)}")
        for req in ("level", "seed", "algorithm"):
            if req not in sdef:
                raise ProfileError(f"security[{i}]: missing required field {req!r}")
        try:
            security.append(SecurityLevel(
                level=_as_int(sdef["level"]),
                seed=_as_bytes(sdef["seed"]),
                algorithm=str(sdef["algorithm"]),
                required_session=_as_int(sdef.get("required_session", 0x03)),
                requires_prior_level=(_as_int(sdef["requires_prior_level"])
                                      if sdef.get("requires_prior_level") is not None else None),
            ))
        except ProfileError:
            raise
        except Exception as e:
            raise ProfileError(f"security[{i}]: {e}")

    dids = {}
    for key, v in d.get("dids", {}).items():
        if not isinstance(v, dict):
            raise ProfileError(f"did {key}: must be an object")
        bad = set(v) - _DID_KEYS
        if bad:
            raise ProfileError(f"did {key}: unknown field(s) {sorted(bad)}")
        if "value" not in v:
            raise ProfileError(f"did {key}: missing required field 'value'")
        try:
            did = _as_int(key)
            dids[did] = Did(
                did=did,
                value=_as_bytes(v["value"]),
                readable_in=tuple(_as_int(x) for x in v.get("readable_in", (0x01, 0x03))),
                writable_in=tuple(_as_int(x) for x in v.get("writable_in", ())),
                write_requires_security=bool(v.get("write_requires_security", True)),
                sensitive=bool(v.get("sensitive", False)),
            )
        except ProfileError:
            raise
        except Exception as e:
            raise ProfileError(f"did {key}: {e}")

    routines = {}
    for key, v in d.get("routines", {}).items():
        if not isinstance(v, dict):
            raise ProfileError(f"routine {key}: must be an object")
        bad = set(v) - _ROUTINE_KEYS
        if bad:
            raise ProfileError(f"routine {key}: unknown field(s) {sorted(bad)}")
        try:
            rid = _as_int(key)
            routines[rid] = Routine(
                routine_id=rid,
                required_session=_as_int(v.get("required_session", 0x03)),
                requires_security=bool(v.get("requires_security", True)),
                effect=str(v.get("effect", "benign")),
            )
        except Exception as e:
            raise ProfileError(f"routine {key}: {e}")

    try:
        dtcs = [(_as_int(dtc), _as_int(status)) for dtc, status in d.get("dtcs", [])]
    except Exception as e:
        raise ProfileError(f"dtcs: {e}")

    io_dids = {}
    for key, req in d.get("io_dids", {}).items():
        try:
            io_dids[_as_int(key)] = bool(req)
        except Exception as e:
            raise ProfileError(f"io_dids {key}: {e}")

    prof = EcuProfile(
        name=str(d.get("name", "BenchECU")),
        sessions=sessions,
        security=security,
        dids=dids,
        routines=routines,
        dtcs=dtcs,
        supported_services=supported,
    )
    # Secure defaults for every weakness flag: absent means the safe value.
    for flag, secure in _SECURE_FLAG_DEFAULTS.items():
        setattr(prof, flag, bool(d.get(flag, secure)))
    # No open actuators unless the profile declares them.
    prof.io_dids = io_dids
    if "current_sw_version" in d:
        try:
            prof.current_sw_version = _as_int(d["current_sw_version"])
        except Exception as e:
            raise ProfileError(f"current_sw_version: {e}")
    if d.get("max_isotp_rx") is not None:
        try:
            prof.max_isotp_rx = _as_int(d["max_isotp_rx"])
        except Exception as e:
            raise ProfileError(f"max_isotp_rx: {e}")
    if d.get("secaccess_max_attempts") is not None:
        try:
            prof.secaccess_max_attempts = _as_int(d["secaccess_max_attempts"])
        except Exception as e:
            raise ProfileError(f"secaccess_max_attempts: {e}")
    if d.get("crash_trigger"):
        try:
            prof.crash_trigger = _as_bytes(d["crash_trigger"])
        except Exception as e:
            raise ProfileError(f"crash_trigger: {e}")
    return prof


def profile_to_dict(p: EcuProfile, full: bool = False) -> dict:
    # full=True writes every field, for exact round-trip and JSON/Python parity.
    security = []
    for s in p.security:
        entry = {
            "level": f"0x{s.level:02X}",
            "seed": _bytes_repr(s.seed),
            "algorithm": s.algorithm,
            "required_session": f"0x{s.required_session:02X}",
        }
        if s.requires_prior_level is not None:
            entry["requires_prior_level"] = f"0x{s.requires_prior_level:02X}"
        security.append(entry)

    d = {
        "version": PROFILE_SCHEMA_VERSION,
        "name": p.name,
        "sessions": [f"0x{s:02X}" for s in p.sessions],
        "supported_services": [f"0x{s:02X}" for s in p.supported_services],
        "memory_readable_unauthenticated": p.memory_readable_unauthenticated,
        "flash_requires_security": p.flash_requires_security,
        "security": security,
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
    if p.crash_trigger:
        d["crash_trigger"] = _bytes_repr(p.crash_trigger)
    if full:
        d["auth_service_present"] = p.auth_service_present
        d["comm_control_requires_security"] = p.comm_control_requires_security
        d["secure_boot_enforced"] = p.secure_boot_enforced
        d["anti_rollback_enforced"] = p.anti_rollback_enforced
        d["current_sw_version"] = p.current_sw_version
        d["io_dids"] = {f"0x{k:04X}": v for k, v in p.io_dids.items()}
        d["isotp_extended"] = p.isotp_extended
        d["max_isotp_rx"] = p.max_isotp_rx
        d["secaccess_max_attempts"] = p.secaccess_max_attempts
    return d


def profile_from_file(path) -> EcuProfile:
    import json
    from pathlib import Path

    return profile_from_dict(json.loads(Path(path).read_text()))
