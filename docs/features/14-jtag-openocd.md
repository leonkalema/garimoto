# F14. JTAG/SWD handoff via OpenOCD

## What it does
Prepares an OpenOCD session to probe the ECU's chip-level debug interface. The
`garimoto jtag` command writes an OpenOCD config, a probe script, and a runner.
On a bench with a debug probe, the script connects, tries to halt the core, and
reports whether debug is locked.

## What it is not
JTAG and SWD are physical debug pins on the ECU board, not the CAN bus. A UDS
agent cannot reach them. GariMoto is the brain here, not the hammer. You need a
debug probe (J-Link, ST-Link, an FTDI adapter) wired to the test points, and
OpenOCD installed. GariMoto does not open a locked interface, and it cannot. On a
locked part the halt fails, and that is the result: the lock holds.

## Aurix note
Production ECUs usually lock debug through lifecycle fuses. Aurix TriCore uses a
dedicated debug setup, not a generic Cortex target, so the generated config has
placeholders for the interface and target lines you set for your chip.

## Use
```bash
garimoto jtag --output out
# edit out/jtag/openocd.cfg for your probe and target
./out/jtag/probe.sh
# look for: GARIMOTO_RESULT locked=0  (open) or locked=1 (locked)
```

## Tested
`tests/test_jtag.py` checks the handoff files are written, the runner calls
openocd, the probe script reports a lock result, and that OpenOCD detection
returns absent in an environment without it. The live probe is validated on your
bench.
