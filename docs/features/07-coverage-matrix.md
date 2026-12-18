# F7. Coverage matrix

## What it does
Records what the run actually tested, by category, with the outcome for each
item. The report shows this alongside the findings, so a reader sees both what
was found and what ground was covered.

## Why
A findings list alone does not say what was checked. A clean report could mean a
sound ECU or a shallow test. The coverage view removes that doubt. It also shows
what was skipped and why (for example the flash surface, when flash is not
enabled).

## How it works
- A `Coverage` tracker is created per run and shared with every worker through
  the context.
- Workers call `ctx.cover(category, item, result)` as they test, and
  `ctx.cover_skip(category, reason)` when they skip.
- Categories include ecus, services, sessions, security_levels, dids, routines,
  memory and flash. Results are short labels like present, absent, weak, sound,
  gated, open, readable, sensitive.
- The report adds a coverage section to both the JSON and the HTML.

## Tested
`tests/test_coverage.py` runs the agent and asserts the coverage tracker holds
the expected categories and that the JSON and HTML reports carry the matrix.
