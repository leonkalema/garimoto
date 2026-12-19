# F13. Diagnostics manipulation: IO control and communication control

## What they do
Two workers abuse legitimate diagnostic services to change how the ECU behaves,
not just read from it.

- **io_control (0x2F).** Take control of an actuator through
  InputOutputControlByIdentifier. If the ECU grants control without security
  access, an attacker can force an output. The worker returns control to the ECU
  straight after, so nothing is left driven.
- **comm_control (0x28).** Tell the ECU to stop transmitting with
  CommunicationControl disableRxAndTx. If it obeys without security, an attacker
  can silence a safety message on the bus. The worker re-enables communication
  straight after.

## Safety, read this
Both change ECU state, so they run only when `safety.allow_writes` is set. On a
real ECU, io_control moves a real actuator and comm_control silences real
messages. Run only on a bench you own, and expect the function to react. The
workers restore state after each test, but the effect is real while it runs.

## Why these matter
Forcing an actuator and silencing the bus are two of the highest-impact things a
diagnostic attacker can do. An ECU that allows either without security access
has a serious access-control gap (CWE-284), mapped to UN R155 16.2 and 4.3.2.

## Sim support
The profile carries `io_dids` (a map of DID to whether control needs security,
with one planted open actuator) and `comm_control_requires_security` (weak by
default). Set these to model a sound ECU that gates both behind security.

## Tested
`tests/test_manipulate.py` checks: the open actuator is flagged, a secured one is
not, comm disable is flagged on the weak profile and refused on a secured one,
and both workers skip when writes are not enabled.
