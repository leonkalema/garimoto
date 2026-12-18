# F6. External OEM profile from JSON

## What it does
An ECU profile (sessions, services, DIDs, routines, security levels, DTCs, and
the planted-weakness flags) can be loaded from a JSON file instead of code. This
lets you keep OEM maps and test targets as data.

## Why
Different ECUs expose different DIDs, routines and security levels. Editing
Python to model each one does not scale. A JSON profile is something you can
keep per project and share.

## Format
- Byte values are hex strings, "ascii:TEXT" for readable text, or a list of ints.
- Ids are ints or "0x.." strings.

Dump the default profile to start from:

    garimoto sim-profile ecu-profile.json

Then point a config at it:

    "target": { "transport": "virtual", "profile_path": "ecu-profile.json" }

## How it works
`profile_from_dict`, `profile_from_file` and `profile_to_dict` convert between an
`EcuProfile` and plain data. The runner loads `target.profile_path` for the
virtual transport and hands the profile to the sim.

## Tested
`tests/test_profile_io.py` roundtrips the default profile through JSON, loads a
custom profile from a file and runs the agent against it, and checks the hex and
ascii byte forms.
