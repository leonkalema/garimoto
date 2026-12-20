# ECU profile specification, version 1

A profile describes how a simulated ECU behaves. It is the input that defines a
virtual target for a scan. This is a versioned, validated format with one rule
above all others.

## The rule that matters most

A profile describes ECU behaviour. It never grants permission to act on
hardware. Execution permissions (`allow_writes`, `allow_flash`,
`allow_ecu_reset`, `dry_run`, `bench_confirmed`) live in the config's safety
section and nowhere else. A profile that contains any of them is rejected.
Loading a profile cannot turn on a single permission.

## How to create one

```bash
python3 -m garimoto.cli sim-profile --full my-ecu.json   # every field
python3 -m garimoto.cli sim-profile my-ecu.json          # common fields only
```

Edit the file, then point a config at it:

```bash
python3 -m garimoto.cli init cfg.json   # set target.profile_path to my-ecu.json
python3 -m garimoto.cli scan cfg.json --output runs/myecu
```

The Python `EcuProfile` and the JSON form have feature parity. Anything you can
build in Python you can write in JSON with `--full`, and a profile round-trips
through export and import without loss.

## Validation

- The loader rejects unknown fields, with the offending name in the error.
- It rejects any execution-permission key, as above.
- Type and format errors name the field path, for example `security[0]: ...`.
- `version` is checked. Version 1 is current. A profile with no `version` is
  read as version 1, so older profiles keep working.

## Secure defaults

Every weakness flag defaults to the safe value when omitted. You never create a
weak ECU by forgetting a field. You opt into a weakness by setting it.

| Field | Secure default | Weakness when set to |
| --- | --- | --- |
| `memory_readable_unauthenticated` | `false` | `true` |
| `flash_requires_security` | `true` | `false` |
| `comm_control_requires_security` | `true` | `false` |
| `secure_boot_enforced` | `true` | `false` |
| `anti_rollback_enforced` | `true` | `false` |
| `auth_service_present` | `false` | n/a (feature flag) |
| `io_dids` | `{}` (no actuators) | a DID mapped to `false` |

## Field reference

- `version`: schema version string. `"1"`.
- `name`: display name.
- `sessions`: diagnostic sessions the ECU enters, e.g. `["0x01","0x03"]`.
- `supported_services`: UDS SIDs the ECU answers.
- `security`: list of SecurityAccess levels. Each has `level` (odd seed
  subfunction), `seed` (hex), `algorithm`, `required_session`, and optional
  `requires_prior_level`.
- `dids`: map of DID to `{value, readable_in, writable_in,
  write_requires_security, sensitive}`. `value` is `ascii:TEXT` or hex.
- `routines`: map of routine id to `{required_session, requires_security,
  effect}`. `effect` is `benign`, `reset`, or `actuator`.
- `dtcs`: list of `[dtc, status]`.
- `io_dids`: map of DID to whether 0x2F control of it needs security.
- `crash_trigger`: a payload prefix (hex) that makes the ECU go silent, for the
  watchdog.
- `current_sw_version`: integer, for anti-rollback modelling.

## What a profile is not

A profile does not decide what the scan is allowed to do. It only decides how
the ECU answers. The write, flash and reset tests run only when the config's
safety section enables them, and denied operations are blocked at the transport
regardless of any profile. See [PLANNING_CONTRACT.md](PLANNING_CONTRACT.md).
