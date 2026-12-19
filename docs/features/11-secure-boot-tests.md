# F11. Secure-boot tests: tamper acceptance and anti-rollback

## What they do
Two workers probe secure boot from the diagnostic side, with no hardware attack.

- **secure_boot_tamper.** Push an unsigned or modified image through the UDS
  update flow (0x34 RequestDownload, 0x36 TransferData, 0x37 RequestTransferExit).
  If the ECU installs it, secure boot is not enforcing signature verification.
- **anti_rollback.** Push a validly-signed but older image. If the ECU accepts
  the downgrade, it has no rollback protection (UN R156).

## What they can and cannot do
They reveal a broken secure boot. They do not defeat a sound one. A tool that
speaks UDS cannot break a correct signature check or glitch the boot ROM. These
tests show whether the ECU's own verification holds.

## Safety, read this
Both drive a real firmware download. They are flash-class actions, so they run
only when `safety.allow_flash` is set. On a real ECU, an accepted image means you
just flashed it. Run these only against a bench ECU you own, with images you
control. The worker skips with a clear message when flash is off, or when no
image is supplied on real hardware.

## Images
- Real hardware: set `firmware.tampered_image` and `firmware.older_image` to paths
  of firmware files you supply.
- Virtual transport: the workers synthesize sim images, so no files are needed.
  The sim models signature validity and version through a documented convention
  in `sim_firmware_image`. A real ECU and real images do not use that convention.

## Sim support
The profile carries `secure_boot_enforced` and `anti_rollback_enforced` (both
true by default, a sound ECU) and `current_sw_version`. The virtual ECU verifies
the accumulated image at transfer exit and rejects a bad signature or an older
version.

## Tested
`tests/test_secureboot.py` checks: a sound profile rejects both the tampered and
the older image; a profile with secure boot off raises the critical finding; a
profile with anti-rollback off raises the high finding; and both workers skip
when flash is not enabled.
