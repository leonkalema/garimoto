# Responsible Use Policy

GariMoto is an offensive security tool for automotive ECUs. It can read, change,
and disrupt how an ECU behaves. Used wrongly it can break equipment, break the
law, and put people at risk. This policy sets the terms for using it. Using
GariMoto means you accept them.

This document is not legal advice. You are responsible for knowing and following
the law where you operate.

## Authorized use only

Use GariMoto only against a target that meets all of these:

- You own it, or you hold explicit written authorization to test it.
- The authorization names the target, the scope, and a time window.
- The target is on a bench or an isolated lab bus, not a vehicle in service.

If any of these is missing, do not run GariMoto against the target.

## Never

- Never test a vehicle on a public road, in service, or carrying people.
- Never test an ECU, vehicle, or bus you do not own or are not authorized to test.
- Never test third-party or shared infrastructure without that owner's written
  permission.
- Never use GariMoto to cause damage, to disrupt a service, or to gain access you
  are not entitled to.

## Legal

Running scans, probes, or writes against a system you are not authorized to test
can be a crime on its own, regardless of outcome. Laws that can apply include
unauthorized-access and computer-misuse law in your country, data-protection law
where personal data is involved (a vehicle can hold location, identifiers, and
other personal data), and automotive type-approval and road-traffic rules. In
the EU and UNECE markets, UN R155 and R156 and ISO/SAE 21434 shape how vehicle
cybersecurity is governed. Know what applies to you before you start.

## Physical safety

Several GariMoto actions change ECU state and can cause real harm on real
hardware:

- Writing data, running routines, and flashing can brick an ECU.
- IO control forces an actuator, which can move a physical output.
- Communication control silences the ECU on the bus, which can drop safety
  messages.
- Secure-boot and rollback tests perform a real firmware write.
- A glitch campaign drives a fault-injection rig against the chip.

Run these only on a bench ECU you own, on an isolated bus, with the function free
to react safely. Keep writes and flash off until you mean them. First runs go
against the built-in virtual ECU or a bench ECU you own, never a live vehicle.

## How the tool enforces this

GariMoto is built to fail safe:

- A run refuses to start until you confirm the target is a bench or isolated lab
  bus (`safety.bench_confirmed`).
- Writes, ECU reset, flash, actuator control, and communication control are off
  by default, each behind its own explicit flag.
- Dry-run blocks every state-changing action.
- A watchdog halts the run if the ECU goes unresponsive.
- Actuator and communication-control tests return the ECU to its prior state
  after the check.

These are guards, not a substitute for judgment. You are still responsible for
every action you enable.

## Findings

A finding from GariMoto may reveal a real weakness in a product many people
depend on. Handle it responsibly. Report it to the affected manufacturer or
supplier through their disclosure or PSIRT process, give them reasonable time to
fix it, and do not publish details that would help an attacker before a fix is
available. See [SECURITY.md](SECURITY.md).

## If you do not agree

If you do not accept this policy, do not download, install, or use GariMoto.
