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
        "pqc": result.exploration.extras.get("pqc_readiness"),
    }


def _html(result: RunResult, data: dict) -> str:
    findings = data["findings"]

    # Severity tally for the threat bar.
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    threat_cells = "".join(
        f'<div class="tcell tcell--{s}"><b>{counts[s]}</b><span>{s}</span></div>'
        for s in SEV_ORDER
    )
    top_sev = next((s for s in SEV_ORDER if counts.get(s)), "info")

    # Findings as numbered forensic entries.
    rows = []
    for i, f in enumerate(findings, 1):
        sev = f["severity"]
        ev = " ".join(e[:10] for e in f["evidence_ids"]) or "--"
        stamp = '<span class="stamp">VERIFIED</span>' if f["confirmed"] else ""
        rows.append(f"""
      <article class="fnd fnd--{sev}">
        <div class="fnd__rail"></div>
        <div class="fnd__main">
          <div class="fnd__head">
            <span class="fid">FND-{i:03d}</span>
            <span class="tag tag--{sev}">{html.escape(sev.upper())}</span>
            {stamp}
          </div>
          <h3 class="fnd__title">{html.escape(f['title'])}</h3>
          <p class="fnd__detail">{html.escape(f['detail'])}</p>
          <div class="kv">
            <div><span class="k">R155</span><span class="v">{html.escape(f['r155_class'] or '--')}</span></div>
            <div><span class="k">CWE</span><span class="v">{html.escape(f['cwe'] or '--')}</span></div>
            <div><span class="k">ASSET</span><span class="v mono">{html.escape(', '.join(f['assets']) or '--')}</span></div>
            <div><span class="k">EVIDENCE</span><span class="v mono">{html.escape(ev)}</span></div>
          </div>
        </div>
      </article>""")
    findings_html = "\n".join(rows) or '<p class="empty">No findings. The surface tested came back clean.</p>'

    # Coverage as a diagnostic matrix of tiles.
    cov = data.get("coverage", {})
    tiles = []
    for category, info in sorted(cov.get("matrix", {}).items()):
        br = " ".join(f"{k}:{v}" for k, v in sorted(info["by_result"].items()))
        tiles.append(
            f'<div class="ctile"><div class="ctile__cat">{html.escape(category)}</div>'
            f'<div class="ctile__n">{info["tested"]}</div>'
            f'<div class="ctile__r mono">{html.escape(br)}</div></div>'
        )
    for category, reason in sorted(cov.get("skipped", {}).items()):
        tiles.append(
            f'<div class="ctile ctile--skip"><div class="ctile__cat">{html.escape(category)}</div>'
            f'<div class="ctile__n">--</div>'
            f'<div class="ctile__r mono">skipped: {html.escape(reason)}</div></div>'
        )
    coverage_html = (
        f'<div class="cgrid">{"".join(tiles)}</div>' if tiles
        else '<p class="empty">No coverage recorded.</p>'
    )

    pqc = data.get("pqc")
    pqc_html = ""
    if pqc and pqc.get("rows"):
        dot_green = "\U0001F7E2"
        dot_red = "\U0001F534"
        dot_grey = "\u26AA"
        prow_list = []
        for r in pqc["rows"]:
            if r["transport"] == "delivered":
                mark = dot_green
            elif r["transport"] == "size_rejected":
                mark = dot_red
            else:
                mark = dot_grey
            code = html.escape(r["response_code"] or "--")
            prow_list.append(
                "<tr><td>" + html.escape(r["profile"]) + "</td>"
                "<td class=\"num\">" + str(r["signature_bytes"]) + "</td>"
                "<td class=\"num\">" + str(r["message_bytes"]) + "</td>"
                "<td>" + html.escape(r["length_format"]) + "</td>"
                "<td>" + mark + " " + html.escape(r["transport"]) + "</td>"
                "<td class=\"mono\">" + code + "</td></tr>"
            )
        prows = "".join(prow_list)
        header = (
            html.escape(pqc.get("service", "")) + " over " + html.escape(pqc.get("transport", ""))
            + " &middot; largest delivered " + str(pqc.get("largest_delivered_bytes", 0)) + " bytes"
            + " &middot; verification " + html.escape(pqc.get("verification", "not_assessed"))
        )
        pqc_html = (
            "<h2>Post-Quantum Readiness</h2>"
            "<div style=\"color:var(--dim);font-size:13px;margin:-6px 0 8px\">" + header + "</div>"
            "<table class=\"pqc\"><thead><tr><th>Profile</th><th>Signature B</th>"
            "<th>Message B</th><th>Length</th><th>Transport</th><th>Code</th></tr></thead>"
            "<tbody>" + prows + "</tbody></table>"
        )

    # Assets as tagged mono rows.
    assets_html = "".join(
        f'<div class="arow"><span class="akind">{html.escape(a["kind"])}</span>'
        f'<span class="akey mono">{html.escape(a["key"])}</span>'
        f'<span class="alabel">{html.escape(a["label"])}</span></div>'
        for a in data["assets"]
    ) or '<p class="empty">none</p>'

    verified = "PASS" if data["verified"] else "FAIL"
    stopped = html.escape(data["stopped_reason"] or "completed")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GARIMOTO // {html.escape(data['target'])}</title>
<style>
  :root {{
    --bg: #0a0b0d; --panel: #101216; --panel2: #15181e; --line: #23262e;
    --ink: #e7e9ec; --dim: #8b929e; --faint: #5b616c;
    --red: #ff2d2d; --crit: #ff2d2d; --high: #ff6b2c; --med: #ffb020; --low: #4ea8de; --info: #6b7280;
    --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: var(--mono); font-size: 14px; line-height: 1.55;
    background-image: repeating-linear-gradient(0deg, rgba(255,255,255,.015) 0 1px, transparent 1px 3px);
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; padding: 0 24px 80px; }}

  /* header band */
  .band {{ height: 4px; background: linear-gradient(90deg, var(--red), #7a0000); }}
  header {{ border-bottom: 1px solid var(--line); padding: 28px 0 22px; }}
  .wordmark {{ font-size: 34px; font-weight: 800; letter-spacing: 6px; margin: 0; color: #fff; }}
  .wordmark b {{ color: var(--red); }}
  .tagline {{ color: var(--faint); font-size: 12px; letter-spacing: 2px; text-transform: uppercase; margin: 6px 0 20px; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1px; background: var(--line); border: 1px solid var(--line); }}
  .meta > div {{ background: var(--panel); padding: 10px 12px; }}
  .meta .k {{ color: var(--faint); font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; display: block; }}
  .meta .v {{ color: var(--ink); }}
  .meta .v.ok {{ color: #35d07f; }} .meta .v.bad {{ color: var(--red); }}

  /* threat bar */
  .threat {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 1px; background: var(--line); border: 1px solid var(--line); margin: 28px 0; }}
  .tcell {{ background: var(--panel); padding: 16px 12px; text-align: center; border-top: 3px solid var(--line); }}
  .tcell b {{ display: block; font-size: 30px; font-weight: 800; color: var(--ink); }}
  .tcell span {{ font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; color: var(--faint); }}
  .tcell--critical {{ border-top-color: var(--crit); }}
  .tcell--high {{ border-top-color: var(--high); }}
  .tcell--medium {{ border-top-color: var(--med); }}
  .tcell--low {{ border-top-color: var(--low); }}
  .tcell--info {{ border-top-color: var(--info); }}

  /* section headers */
  h2 {{ font-size: 12px; letter-spacing: 3px; text-transform: uppercase; color: var(--dim);
        margin: 40px 0 14px; padding-bottom: 8px; border-bottom: 1px solid var(--line); }}
  h2::before {{ content: "// "; color: var(--red); }}

  /* findings */
  .fnd {{ display: flex; background: var(--panel); border: 1px solid var(--line); margin: 10px 0; }}
  .fnd__rail {{ width: 4px; background: var(--info); flex: none; }}
  .fnd--critical .fnd__rail {{ background: var(--crit); }}
  .fnd--high .fnd__rail {{ background: var(--high); }}
  .fnd--medium .fnd__rail {{ background: var(--med); }}
  .fnd--low .fnd__rail {{ background: var(--low); }}
  .fnd__main {{ padding: 14px 18px; flex: 1; min-width: 0; }}
  .fnd__head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }}
  .fid {{ color: var(--faint); font-size: 11px; letter-spacing: 1px; }}
  .tag {{ font-size: 10px; font-weight: 700; letter-spacing: 1.5px; padding: 2px 8px; color: #0a0b0d; }}
  .tag--critical {{ background: var(--crit); }} .tag--high {{ background: var(--high); }}
  .tag--medium {{ background: var(--med); }} .tag--low {{ background: var(--low); color: #fff; }}
  .tag--info {{ background: var(--info); color: #fff; }}
  .stamp {{ margin-left: auto; font-size: 10px; letter-spacing: 2px; color: #35d07f; border: 1px solid #1f6b43; padding: 2px 8px; }}
  .fnd__title {{ margin: 0 0 6px; font-size: 16px; font-weight: 700; color: #fff; }}
  .fnd__detail {{ margin: 0 0 12px; color: var(--dim); font-size: 13px; }}
  .kv {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 1px; background: var(--line); border: 1px solid var(--line); }}
  .kv > div {{ background: var(--panel2); padding: 7px 10px; display: flex; gap: 10px; }}
  .kv .k {{ color: var(--faint); font-size: 10px; letter-spacing: 1.5px; min-width: 64px; }}
  .kv .v {{ color: var(--ink); font-size: 12px; word-break: break-word; }}
  .mono {{ font-family: var(--mono); }}

  table.pqc{{width:100%;border-collapse:collapse;font-size:13px;margin:4px 0 14px}}
  table.pqc th{{text-align:left;color:var(--faint);font-weight:600;border-bottom:1px solid var(--line,#222);padding:4px 8px}}
  table.pqc td{{padding:4px 8px;border-bottom:1px solid var(--line,#1a1a1a)}}
  table.pqc td.num{{text-align:right;font-variant-numeric:tabular-nums}}
  table.pqc td.mono{{font-family:monospace}}
  /* coverage grid */
  .cgrid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 1px; background: var(--line); border: 1px solid var(--line); }}
  .ctile {{ background: var(--panel); padding: 12px; }}
  .ctile--skip {{ background: var(--panel2); opacity: .75; }}
  .ctile__cat {{ font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; color: var(--faint); }}
  .ctile__n {{ font-size: 26px; font-weight: 800; color: var(--ink); line-height: 1.1; }}
  .ctile__r {{ font-size: 11px; color: var(--dim); }}

  /* assets */
  .arow {{ display: flex; align-items: baseline; gap: 12px; padding: 7px 0; border-bottom: 1px solid var(--line); font-size: 13px; }}
  .akind {{ font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #0a0b0d; background: var(--dim); padding: 1px 7px; flex: none; }}
  .akey {{ color: var(--red); flex: none; }}
  .alabel {{ color: var(--dim); }}

  .empty {{ color: var(--faint); padding: 10px 0; }}

  footer {{ margin-top: 48px; border: 1px solid #3a1414; border-left: 4px solid var(--red); background: #140a0a; padding: 16px 18px; color: var(--dim); font-size: 12px; }}
  footer b {{ color: var(--red); letter-spacing: 1px; }}
</style>
</head>
<body>
<div class="band"></div>
<div class="wrap">
  <header>
    <h1 class="wordmark">GARI<b>MOTO</b></h1>
    <div class="tagline">it talks to the bus // the bus talks back</div>
    <div class="meta">
      <div><span class="k">Target</span><span class="v">{html.escape(data['target'])}</span></div>
      <div><span class="k">Transport</span><span class="v">{html.escape(data['transport'])}</span></div>
      <div><span class="k">Findings</span><span class="v">{len(findings)}</span></div>
      <div><span class="k">Top severity</span><span class="v">{html.escape(top_sev.upper())}</span></div>
      <div><span class="k">Integrity</span><span class="v {'ok' if data['verified'] else 'bad'}">{verified}</span></div>
      <div><span class="k">Run</span><span class="v">{stopped}</span></div>
    </div>
  </header>

  <div class="threat">{threat_cells}</div>

  <div style="color:var(--dim);font-size:13px;margin:-8px 0 8px">
    <span style="color:var(--faint)">GOAL</span> &nbsp; {html.escape(data['goal'])}<br>
    <span style="color:var(--faint)">WORKERS</span> &nbsp; {html.escape(', '.join(data['workers_run']) or 'none')}
  </div>

  <h2>Findings</h2>
  {findings_html}

  {pqc_html}

  <h2>Coverage Matrix</h2>
  {coverage_html}

  <h2>Assets Discovered</h2>
  {assets_html}

  <footer>
    <b>GARIMOTO</b> &mdash; bench and lab use only, with written authorization.
    Severity reflects damage potential and reachability, not a raw CVSS score.
    A finding stamped VERIFIED re-hashed to its stored evidence id. That proves
    the evidence is intact and untampered. It does not prove the finding's
    conclusion is correct, nor that it is exploitable on real hardware. Integrity
    is not accuracy. Reproduce any finding frame for frame from replay.json.
  </footer>
</div>
</body>
</html>"""
