# F1. Bus-wide ECU discovery

## What it does
Before testing one target, GariMoto sweeps the bus for every responding ECU. It
sends a harmless DiagnosticSessionControl (default session) to a set of standard
11-bit request ids and records each id that answers, with its response id.

## Why
A real vehicle bus carries many ECUs. Testing only the configured target misses
the rest of the diagnostic surface. Each responder is its own target.

## How it works
- The virtual bus is now a multicast fabric (`MulticastBus`), so one tester and
  several ECUs share one bus, like real CAN where every node hears every frame
  and filters by arbitration id.
- The `ecu_discovery` worker runs first in the pipeline. It needs a raw CAN port
  (`WorkerContext.can_bus`). For the virtual sim and SocketCAN this is provided.
  For DoIP there is no CAN bus, so the worker notes that discovery was skipped.
- Sweep set: request ids 0x7E0 to 0x7E7, response id = request + 8. Extend per
  OEM as needed.

## Result
Each responder becomes an `ecu:` asset in the report. More than one responder
raises an informational finding listing them.

## Tested
`tests/test_ecu_discovery.py` stands up a multicast bus with two ECUs at
different id pairs and asserts both are found, and that a single-ECU run finds
exactly one.

## Bench note
On SocketCAN the sweep runs against the real bus. Keep the id set tight for a
quiet bus. Discovery sends only a default-session request, which is read-only.
