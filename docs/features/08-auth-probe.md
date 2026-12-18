# F8. Authentication service probe (UDS 0x29)

## What it does
Checks whether the ECU implements the certificate-based Authentication service
(UDS 0x29, ISO 14229:2020), and records its posture.

## Why
0x29 is the modern, certificate-based access method, stronger than 0x27 seed/key.
Knowing it is present matters, and so does the common mistake of leaving a weak
0x27 path exposed alongside it, which undercuts the stronger method.

## How it works
- Enter the extended session, then probe 0x29 deAuthenticate (0x00), the safest
  sub-function for a presence check.
- A positive response, or a negative that is not serviceNotSupported, means the
  service exists. The worker records an informational finding and notes to check
  for a parallel weak 0x27 path.
- It does not attempt a certificate exchange, which needs real certificates.

## Sim support
The virtual ECU answers 0x29 when its profile has `auth_service_present = True`.
Off by default, since many current ECUs do not implement it.

## Tested
`tests/test_auth_probe.py` confirms presence is found and flagged on a profile
with 0x29 enabled, and that the default profile reports it absent.
