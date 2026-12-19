# F15. Glitch-campaign sync scaffold

## What it does
Makes GariMoto the brain of a fault-injection campaign. It sweeps glitch
parameters and arms a glitcher to fire at the exact moment the ECU checks
something, like the security-access key or the secure-boot signature. A success
is the ECU doing what it should have refused: the fault bypassed the check.

## What it is not
GariMoto does not produce the fault, and it cannot. Voltage, clock, EM and laser
glitching need a physical rig: a ChipWhisperer or an FPGA glitcher, power or
clock access to the chip, and sometimes decapping. GariMoto supplies the loop,
the parameter sweep, and the timing. The glitcher is the hammer.

## Pieces
- `GlitchParams`: one point in the space (ext_offset, width, offset, repeat).
- `GlitchController`: arms the fault. `ChipWhispererGlitcher` drives a
  ChipWhisperer scope (lazy import, bench only). `MockGlitcher` is deterministic
  for testing the sweep logic.
- `GlitchCampaign`: sweeps a grid, runs one attempt per parameter set, stops on
  the first success. The `attempt` callable is the sync point.

## The sync point
`attempt()` is where the UDS step happens. On real hardware it arms the
glitcher, sends the key or transfer-exit, and reads the response. The ECU
operation pulls the trigger line, so the glitch fires during the verify. GariMoto
owns the loop; you own the attempt and the glitcher.

## Demo
```bash
garimoto glitch
```
Runs the sweep against a simulated vulnerable check, no hardware, and prints the
winning parameters. For real use, wire a ChipWhisperer, use
`ChipWhispererGlitcher`, and make `attempt()` drive the UDS step.

## Tested
`tests/test_glitch.py` checks the campaign finds the vulnerable window with the
mock glitcher, stops on the first success, reports none when the window is out of
range, and that the ChipWhisperer backend is import-guarded. The live glitch is
validated on your bench.
