# Security Policy

This covers two things: how to report a security problem in GariMoto itself, and
how to handle a weakness you find in a product using GariMoto.

## Reporting a vulnerability in GariMoto

If you find a security problem in GariMoto's own code, report it privately. Do
not open a public issue for it.

- Preferred: use GitHub private vulnerability reporting on this repository
  (the Security tab, "Report a vulnerability").
- Or email the maintainer at: `<add your security contact email>`.

Please include what you found, how to reproduce it, and the impact. You will get
an acknowledgement, and an honest estimate of when a fix will land. Coordinated
disclosure is welcome. Please give a reasonable window before publishing.

## Supported versions

GariMoto is pre-1.0 and moves fast. Security fixes land on the latest version
only. Pin a commit if you need stability, and update to pick up fixes.

## Scope

In scope: the GariMoto code in this repository, its handling of inputs, and its
safety gates. Out of scope: the optional third-party tools it hands off to
(Ghidra, OpenOCD, ChipWhisperer, python-can) and the LLM providers. Report issues
in those to their own projects.

## Findings you produce with GariMoto

GariMoto can reveal real weaknesses in vehicles and ECUs. That comes with
responsibility.

- Report the weakness to the affected manufacturer or supplier first, through
  their PSIRT, security contact, or bug-bounty process.
- Give them a reasonable time to fix it before any public disclosure. Coordinated
  disclosure protects the people who drive these vehicles.
- Do not publish exploit details, keys, or firmware that would let an attacker
  reproduce harm before a fix is available.
- Follow any authorization and scope you were given. A finding outside your
  authorized scope is still a finding you were not authorized to produce.
- Keep evidence (the GariMoto report, replay, and audit log) so the vendor can
  reproduce and verify.

In UNECE markets, manufacturers run a cybersecurity management system under UN
R155. Routing a finding through their process is the fastest path to a fix.

## No bounty

This project does not run a bug-bounty program and offers no payment for reports.
Reports are handled on a best-effort basis.
