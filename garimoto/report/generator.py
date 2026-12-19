"""Report generator. Writes JSON, an ISO 21434-flavoured HTML report, and a
replay file of the raw payload traffic.

Severity is presented by damage potential and how reachable the issue is, not a
raw CVSS number, because an ECU finding's impact depends on the vehicle function
behind it. The JSON is the machine-readable source of truth. The HTML is for
reading. The replay file lets any finding be reproduced frame for frame.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

from ..agent.core import RunResult

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {
    "critical": "#b00020",
    "high": "#d9480f",
    "medium": "#b8860b",
    "low": "#2b6cb0",
    "info": "#555",
}


def write_reports(result: RunResult, out_dir: str | Path) -> dict[str, str]:
    from .sarif import to_sarif

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    data = _result_dict(result)
    (out / "report.json").write_text(json.dumps(data, indent=2))
    (out / "replay.json").write_text(json.dumps(result.frames.to_dict(), indent=2))
    (out / "audit.json").write_text(json.dumps(result.audit.to_dict(), indent=2))
    (out / "report.html").write_text(_html(result, data))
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
    }


def _html(result: RunResult, data: dict) -> str:
    rows = []
    for f in data["findings"]:
        color = SEV_COLOR.get(f["severity"], "#555")
        ev = ", ".join(e[:12] for e in f["evidence_ids"]) or "none"
        rows.append(
            f"""
          <div class="finding">
            <div class="sev" style="background:{color}">{html.escape(f['severity'].upper())}</div>
            <div class="body">
              <h3>{html.escape(f['title'])} {'✓' if f['confirmed'] else ''}</h3>
              <p>{html.escape(f['detail'])}</p>
              <dl>
                <div><dt>R155</dt><dd>{html.escape(f['r155_class'] or '-')}</dd></div>
                <div><dt>CWE</dt><dd>{html.escape(f['cwe'] or '-')}</dd></div>
                <div><dt>Assets</dt><dd>{html.escape(', '.join(f['assets']) or '-')}</dd></div>
                <div><dt>Evidence</dt><dd>{html.escape(ev)}</dd></div>
              </dl>
            </div>
          </div>"""
        )
    findings_html = "\n".join(rows) or "<p>No findings.</p>"

    assets_html = "\n".join(
        f"<li><code>{html.escape(a['key'])}</code> {html.escape(a['label'])}</li>"
        for a in data["assets"]
    ) or "<li>none</li>"

    cov = data.get("coverage", {})
    cov_rows = []
    for category, info in sorted(cov.get("matrix", {}).items()):
        by_result = ", ".join(f"{k}: {v}" for k, v in sorted(info["by_result"].items()))
        cov_rows.append(
            f"<tr><td>{html.escape(category)}</td><td>{info['tested']}</td>"
            f"<td>{html.escape(by_result)}</td></tr>"
        )
    for category, reason in sorted(cov.get("skipped", {}).items()):
        cov_rows.append(
            f"<tr><td>{html.escape(category)}</td><td>skipped</td>"
            f"<td>{html.escape(reason)}</td></tr>"
        )
    coverage_html = (
        "<table class='cov'><thead><tr><th>Category</th><th>Tested</th><th>Outcome</th></tr></thead>"
        "<tbody>" + "\n".join(cov_rows) + "</tbody></table>"
    ) if cov_rows else "<p>No coverage recorded.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GariMoto report: {html.escape(data['target'])}</title>
<style>
  body {{ font: 15px/1.5 -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; color: #1a1a1a; background: #f6f7f9; }}
  header {{ background: #11151c; color: #fff; padding: 24px 32px; }}
  header h1 {{ margin: 0 0 4px; font-size: 22px; }}
  header p {{ margin: 2px 0; color: #aeb6c2; font-size: 13px; }}
  main {{ max-width: 920px; margin: 0 auto; padding: 24px 32px 64px; }}
  .summary {{ background: #fff; border: 1px solid #e2e5ea; border-radius: 10px; padding: 16px 20px; margin: 16px 0 28px; }}
  .finding {{ display: flex; background: #fff; border: 1px solid #e2e5ea; border-radius: 10px; margin: 12px 0; overflow: hidden; }}
  .finding .sev {{ color: #fff; font-weight: 700; font-size: 11px; letter-spacing: .5px; padding: 14px 10px; writing-mode: vertical-rl; text-align: center; }}
  .finding .body {{ padding: 12px 18px; }}
  .finding h3 {{ margin: 2px 0 6px; font-size: 16px; }}
  .finding p {{ margin: 0 0 10px; }}
  dl {{ display: grid; grid-template-columns: 1fr 1fr; gap: 2px 16px; margin: 0; font-size: 13px; }}
  dl > div {{ display: flex; gap: 6px; }}
  dt {{ color: #6b7280; font-weight: 600; }}
  dd {{ margin: 0; }}
  code {{ background: #eef0f3; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
  h2 {{ font-size: 15px; text-transform: uppercase; letter-spacing: .5px; color: #4b5563; margin-top: 32px; }}
  .note {{ font-size: 12px; color: #6b7280; margin-top: 40px; border-top: 1px solid #e2e5ea; padding-top: 12px; }}
  table.cov {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e5ea; border-radius: 10px; overflow: hidden; font-size: 13px; }}
  table.cov th, table.cov td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #eef0f3; }}
  table.cov th {{ background: #f0f2f5; color: #4b5563; }}
</style>
</head>
<body>
<header>
  <h1>GariMoto security report</h1>
  <p>Target: {html.escape(data['target'])} ({html.escape(data['transport'])})</p>
  <p>Goal: {html.escape(data['goal'])}</p>
</header>
<main>
  <div class="summary">
    <strong>{html.escape(data['summary'])}</strong><br>
    Workers run: {html.escape(', '.join(data['workers_run']) or 'none')}<br>
    Evidence verified: {data['verified']} &middot; Stopped: {html.escape(data['stopped_reason'] or 'normal')}
  </div>
  <h2>Findings</h2>
  {findings_html}
  <h2>Coverage</h2>
  {coverage_html}
  <h2>Assets discovered</h2>
  <ul>{assets_html}</ul>
  <p class="note">
    GariMoto. Bench and lab use only, with written authorization. Severity reflects
    damage potential and reachability, not a raw CVSS score. A finding marked with a
    check has evidence that re-hashed to its stored id. Reproduce any finding from
    replay.json.
  </p>
</main>
</body>
</html>"""
