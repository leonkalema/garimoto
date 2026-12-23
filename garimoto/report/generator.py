"""Report generator. Writes JSON, an interactive HTML report, and a replay
file of the raw payload traffic.

Severity is presented by damage potential and how reachable the issue is, not a
raw CVSS number, because an ECU finding's impact depends on the vehicle function
behind it. The JSON is the machine-readable source of truth and carries the full
evidence for replay. The HTML is the GariMoto report viewer with this run
embedded: it is the shareable artifact, so its embedded copy is redacted
(evidence reduced to ids, captured seed/key pairs masked). The replay file lets
any finding be reproduced frame for frame.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from ..agent.core import RunResult

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

_VIEWER = Path(__file__).parent / "viewer.html"
_DOCDATA = '<script type="application/json" id="documentData">null</script>'


def write_reports(result: RunResult, out_dir: str | Path) -> dict[str, str]:
    from .sarif import to_sarif

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    data = _result_dict(result)
    (out / "report.json").write_text(json.dumps(data, indent=2))
    (out / "replay.json").write_text(json.dumps(result.frames.to_dict(), indent=2))
    (out / "audit.json").write_text(json.dumps(result.audit.to_dict(), indent=2))
    (out / "report.html").write_text(_viewer_html(data))
    (out / "report.sarif").write_text(json.dumps(to_sarif(result), indent=2))

    return {
        "json": str(out / "report.json"),
        "html": str(out / "report.html"),
        "replay": str(out / "replay.json"),
        "audit": str(out / "audit.json"),
        "sarif": str(out / "report.sarif"),
    }


# Severity ranking, highest first. Used for CI exit-code gating.
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def highest_severity_rank(result: RunResult) -> int:
    """The rank of the most severe finding, or 0 when there are none."""
    ranks = [_SEV_RANK.get(f.severity, 0) for f in result.exploration.findings]
    return max(ranks) if ranks else 0


def meets_threshold(result: RunResult, threshold: str) -> bool:
    """True if any finding is at or above the given severity threshold."""
    want = _SEV_RANK.get(threshold, 0)
    if want == 0:
        return False
    return highest_severity_rank(result) >= want


def _audit_dict(result: RunResult) -> dict:
    """Audit-chain and evidence integrity, for the report consumer.

    chain_valid walks the hash chain; broken_at is the first bad entry index, or
    None when the chain holds. evidence_rehash_ok re-hashes every evidence record
    against its stored id. This is chain of custody, not proof of exploitability.
    """
    ok, bad = result.audit.verify()
    return {
        "algorithm": "sha256",
        "entries": len(result.audit.entries),
        "chain_valid": ok,
        "broken_at": None if ok else bad,
        "evidence_count": len(result.evidence.items),
        "evidence_rehash_ok": result.evidence.verify(),
    }


def _result_dict(result: RunResult) -> dict:
    findings = sorted(
        result.exploration.findings,
        key=lambda f: SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else 99,
    )
    return {
        "tool": "GariMoto",
        "goal": result.config.goal,
        "target": result.config.target.name,
        "transport": result.config.target.transport,
        "summary": result.summary(),
        "verified": result.verified,
        "stopped_reason": result.stopped_reason,
        "workers_run": result.workers_run,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "detail": f.detail,
                "assets": f.asset_keys,
                "evidence_ids": f.evidence_ids,
                "r155_class": f.r155_class,
                "cwe": f.cwe,
                "confirmed": f.confirmed,
            }
            for f in findings
        ],
        "assets": result.assets.to_dict()["assets"],
        "evidence": result.evidence.to_dict()["evidence"],
        "coverage": result.coverage.to_dict(),
        "pqc": result.exploration.extras.get("pqc_readiness"),
        "audit": _audit_dict(result),
    }


# --- HTML viewer output -------------------------------------------------------

# A captured seed/key pair proves the weakness but is live-looking key material.
# The transform name (the finding) stays; the concrete pair is masked in the
# shareable HTML. The full pair remains in report.json and replay.json.
_SEEDKEY = re.compile(r"\bSeed\s+[0-9A-Fa-f]+\s*->\s*key\s+[0-9A-Fa-f]+\.?", re.I)
_SECRET = re.compile(r"\(b?[\"'][^\"']*[\"']\)")


def _redact_detail(text: str) -> str:
    text = _SEEDKEY.sub("[Seed/key pair withheld.]", text)
    text = _SECRET.sub("(value withheld)", text)
    return text


def _viewer_payload(data: dict) -> dict:
    """The run in the viewer's shape, redacted for sharing: evidence ids only,
    assets without raw attrs, captured seed/key pairs masked."""
    findings = [
        {
            "id": f["id"],
            "title": f["title"],
            "severity": f["severity"],
            "detail": _redact_detail(f["detail"]),
            "assets": f["assets"],
            "evidence_ids": f["evidence_ids"],
            "r155_class": f["r155_class"],
            "cwe": f["cwe"],
            "confirmed": f["confirmed"],
        }
        for f in data["findings"]
    ]
    return {
        "tool": "GariMoto",
        "goal": data["goal"],
        "target": data["target"],
        "transport": data["transport"],
        "summary": data["summary"],
        "verified": data["verified"],
        "stopped_reason": data["stopped_reason"],
        "workers_run": data["workers_run"],
        "findings": findings,
        "assets": [
            {"kind": a.get("kind", ""), "key": a.get("key", ""), "label": a.get("label", "")}
            for a in data["assets"]
        ],
        "evidence": [{"id": e["id"]} for e in data["evidence"]],
        "coverage": data["coverage"],
        "pqc": data.get("pqc"),
        "audit": data.get("audit"),
        "_generated": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "_reportedCount": len(findings),
        "_format": "json",
        "_redacted": True,
    }


def _viewer_html(data: dict) -> str:
    """The GariMoto report viewer with this run embedded. Self-contained, and it
    also opens any other GariMoto report.json or report.html dropped onto it."""
    template = _VIEWER.read_text(encoding="utf-8")
    if _DOCDATA not in template:
        raise RuntimeError("viewer template is missing the documentData marker")
    payload = {"report": _viewer_payload(data), "source": f'{data["target"]} assessment'}
    embed = (
        json.dumps(payload, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    return template.replace(
        _DOCDATA,
        '<script type="application/json" id="documentData">' + embed + "</script>",
    )
