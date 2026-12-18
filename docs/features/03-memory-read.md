# F3. Memory-read worker (UDS 0x23)

## What it does
Probes ReadMemoryByAddress. If the ECU returns memory in the default session
with no security access, that is a direct data-extraction weakness.

## Why
Raw memory reads can leak keys, calibration data and secrets straight off the
device. An ECU should gate 0x23 behind security access, or not expose it.

## How it works
- The worker enters the default session, then sends a small, bounded read (16
  bytes from a low address).
- A positive response raises a high finding (memory readable without
  authentication), mapped to R155 7.1 and CWE-200.
- A negative response records that 0x23 exists but is gated.

## Sim support
The virtual ECU now answers 0x23. Its default profile has
`memory_readable_unauthenticated = True`, a planted weakness, so the worker has
something to find. Set it False to model a sound ECU that gates the read.

## Tested
`tests/test_memory_read.py` checks the unauthenticated read is flagged on the
default profile, and that a gated profile produces no finding.
