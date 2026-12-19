"""SARIF 2.1.0 output.

SARIF is the standard format CI and code-scanning tools read (GitHub code
scanning, Azure DevOps, many dashboards). Emitting it lets a team run GariMoto in
a pipeline and see findings in the same place as the rest of their security
results.

Severity maps to SARIF level: critical and high become "error", medium becomes
"warning", low and info become "note". A stable fingerprint per finding lets a
tool deduplicate the same issue across runs, instead of the per-run finding id.
"""

from __future__ import annotations

import hashlib

from ..agent.core import RunResult
from .. import __version__

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/leonkalema/garimoto"

SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _slug(text: str) -> str:
    out = []
    for ch in text.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-")[:60] or "finding"


def _rule_id(finding) -> str:
    if finding.cwe:
        return finding.cwe.replace(" ", "")
    return _slug(finding.title)


def _fingerprint(finding) -> str:
    basis = finding.title + "|" + "|".join(sorted(finding.asset_keys))
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


def to_sarif(result: RunResult) -> dict:
    findings = result.exploration.findings

    # Build the rule set, one rule per distinct finding type.
    rules: dict[str, dict] = {}
    for f in findings:
        rid = _rule_id(f)
        if rid in rules:
            continue
        rules[rid] = {
            "id": rid,
            "name": _slug(f.title).replace("-", "_"),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.detail[:600]},
            "defaultConfiguration": {"level": SEVERITY_TO_LEVEL.get(f.severity, "note")},
            "properties": {
                "security-severity": _security_severity(f.severity),
                "tags": _tags(f),
            },
        }
        if f.r155_class:
            rules[rid]["help"] = {"text": f"UN R155: {f.r155_class}"}

    results = []
    for f in findings:
        rid = _rule_id(f)
        locations = _locations(f, result)
        results.append({
            "ruleId": rid,
            "level": SEVERITY_TO_LEVEL.get(f.severity, "note"),
            "message": {"text": f.detail or f.title},
            "locations": locations,
            "partialFingerprints": {"garimotoFindingV1": _fingerprint(f)},
            "properties": {
                "severity": f.severity,
                "r155_class": f.r155_class,
                "cwe": f.cwe,
                "confirmed": f.confirmed,
                "evidence_ids": f.evidence_ids,
            },
        })

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "GariMoto",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "target": result.config.target.name,
                    "goal": result.config.goal,
                    "workers_run": result.workers_run,
                    "verified": result.verified,
                    "stopped_reason": result.stopped_reason,
                },
            }
        ],
    }


def _locations(finding, result: RunResult) -> list:
    keys = finding.asset_keys or ["ecu:target"]
    locs = []
    for key in keys:
        kind = key.split(":", 1)[0] if ":" in key else "asset"
        locs.append({
            "logicalLocations": [
                {"name": key, "kind": kind, "fullyQualifiedName": f"{result.config.target.name}/{key}"}
            ]
        })
    return locs


def _security_severity(severity: str) -> str:
    # A numeric score many dashboards expect (0.0 to 10.0).
    return {
        "critical": "9.5",
        "high": "8.0",
        "medium": "5.5",
        "low": "3.0",
        "info": "1.0",
    }.get(severity, "1.0")


def _tags(finding) -> list:
    tags = ["automotive", "uds"]
    if finding.cwe:
        tags.append(finding.cwe.lower().replace(" ", ""))
    return tags
