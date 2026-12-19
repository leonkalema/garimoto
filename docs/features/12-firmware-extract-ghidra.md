# F12. Firmware extraction and Ghidra handoff

## What it does
Pulls a memory region off the ECU with ReadMemoryByAddress (0x23), saves it as a
dump, and prepares a Ghidra headless command to reverse it. If the memory comes
back in the default session with no security access, that is a data-extraction
weakness, flagged high.

## Why
If an ECU serves memory unauthenticated, an attacker reads the firmware and any
embedded keys or calibration straight off the bus. Getting the image is also the
first step of real firmware analysis, so the tool hands it to Ghidra.

## What it does and does not do
- It extracts over reads (0x23), so it is not a flash-class action.
- It prepares the Ghidra command and a post-script. It does not reverse the
  firmware itself. That is Ghidra's job, and it runs on your machine.
- The larger-read path over RequestUpload (0x35) stays behind allow_flash and is
  not driven here.

## The Ghidra handoff
After extraction the worker writes, under the run's output directory:
- `firmware.bin`, the dump.
- `ghidra/analyze.sh`, a ready-to-run `analyzeHeadless` command.
- `ghidra/post_script.py`, a post-script that writes a function and string summary.

Run it:
```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
./out/ghidra/analyze.sh
# summary at out/ghidra/ghidra_summary.txt
```

The default processor is `TriCore:LE:32:default`, the Aurix TC3xx class. Set
`firmware.ghidra_processor` for another target. With `firmware.run_ghidra` true
and Ghidra installed, the worker runs the analysis itself.

## Config
```json
"firmware": {
  "dump_address": 0,
  "dump_size": 4096,
  "dump_path": "",
  "ghidra_processor": "TriCore:LE:32:default",
  "run_ghidra": false
}
```

## Tested
`tests/test_firmware.py` extracts a dump from the sim, checks the file and the
finding, checks the gated profile yields no dump, and checks the Ghidra handoff
files and the TriCore processor. Running Ghidra is validated on your machine, not
in the suite.
