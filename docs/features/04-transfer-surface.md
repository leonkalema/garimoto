# F4. Transfer/flash surface worker (UDS 0x34)

## What it does
Checks whether the flash download surface is reachable and whether it opens
without security access. RequestDownload (0x34) is the entry point to writing
firmware.

## Why
An unauthenticated flash path lets an attacker write ECU firmware. This is one
of the highest-impact findings on a vehicle bus, so the tool checks the auth
posture of 0x34 directly.

## Safety
On many ECUs RequestDownload prepares or erases memory. So this is a flash-class
action. The worker runs only when `safety.allow_flash` is true. Otherwise it
reports that the check was skipped. It never sends TransferData (0x36). It probes
the entry point only.

## How it works
- Enter the programming session (0x02), where flashing lives.
- Send a minimal RequestDownload with no prior security access.
- A positive response raises a critical finding (flash surface open without
  authentication). A securityAccessDenied (0x33) records that the surface is
  correctly gated.

## Sim support
The virtual ECU answers 0x34, 0x35 and 0x37 in the programming session. Its
default profile has `flash_requires_security = False`, a planted weakness. Set it
True to model a sound ECU.

## Tested
`tests/test_transfer_surface.py` confirms the critical finding with flash enabled
on the weak profile, that a sound profile is reported as gated, and that the
worker is skipped when flash is not enabled.
