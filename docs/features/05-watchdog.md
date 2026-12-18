# F5. Bus-off / unexpected-reset watchdog

## What it does
Watches whether the ECU is still answering during a run. If it was alive and
goes silent, the agent halts, records a critical finding, and stops so it does
not keep poking a dead or hung ECU.

## Why
A malformed request or an aggressive probe can crash or hang an ECU, or drive
the bus to bus-off. Continuing blindly can leave the ECU in a bad state. The
watchdog turns a config flag into real protection.

## How it works
- Before the loop, the agent pings the ECU with a non-suppressed TesterPresent
  to set a liveness baseline.
- After each worker, if `safety.stop_on_unexpected_reset` is true and the ECU
  was alive, it pings again. No answer means the ECU is gone.
- On loss, the agent adds a critical finding ("ECU became unresponsive during
  the run"), names the worker that preceded the loss, and halts. The frame log
  lets you reproduce the trigger.

## Sim support
For testing, a profile can carry a `crash_trigger`. The virtual ECU stops
answering once it sees a request starting with those bytes, modelling a crash.

## Tested
`tests/test_watchdog.py` gives the sim a crash trigger, runs a worker that hits
it, and asserts the run halts with the critical finding and the watchdog reason.
A healthy run does not trip the watchdog.
