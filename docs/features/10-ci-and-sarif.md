# F10. CI mode and SARIF

## What it does
Lets GariMoto run in a build pipeline. It sets an exit code from the severity of
what it finds, and it writes SARIF so the findings show up in code-scanning
dashboards (GitHub, Azure DevOps, and others).

## Exit codes
- `0` ran and nothing reached the fail-on threshold.
- `1` a finding reached the threshold (CI failure).
- `2` the run did not proceed (for example bench not confirmed).

## Flags
- `--fail-on {critical,high,medium,low,info,none}`. Default `none`, so the normal
  run never fails on findings. Set it in CI.
- `--ci`. Quiet output, and `--fail-on high` unless you set another threshold.
- `--quiet`. Drop the banner and intro lines.

```bash
garimoto scan my-ecu.json --ci                 # fail on high or critical
garimoto scan my-ecu.json --fail-on critical   # fail only on critical
```

## SARIF
Every run writes `report.sarif` (SARIF 2.1.0) next to the other reports.

- Severity maps to SARIF level: critical and high are `error`, medium is
  `warning`, low and info are `note`.
- Each result carries a rule id (CWE when present), a logical location (the ECU,
  service, DID or routine), and a `security-severity` score many dashboards read.
- Each result has a stable fingerprint (`garimotoFindingV1`) built from the title
  and the assets, not the per-run id, so a dashboard deduplicates the same issue
  across runs.

## GitHub Actions example
```yaml
name: ecu-security
on: [push]
jobs:
  garimoto:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }
      - run: pip install -e .
      - run: garimoto scan my-ecu.json --ci --output out
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: out/report.sarif }
```

The scan step fails the job on a high or critical finding. The upload step sends
the SARIF to GitHub code scanning, where the findings appear in the Security tab.

## Tested
`tests/test_sarif.py` checks the SARIF shape, level mapping, locations and stable
fingerprints. `tests/test_cli_ci.py` checks the exit codes: 0 by default, 1 with
`--fail-on high` or `--ci`, and that `report.sarif` is written.
