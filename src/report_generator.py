"""HTML report generator for Phase 4 analysis.

Input: Phase 4 response JSON dict produced by src/da_agent.py
Output: saved HTML file (easy to demo inside Docker).
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


def _esc(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _section(title: str, body_html: str) -> str:
    return (
        f"<section style='margin:14px 0;'>"
        f"<h2 style='margin:6px 0 8px 0;font-size:18px;'>{_esc(title)}</h2>"
        f"{body_html}"
        f"</section>"
    )


def _table(rows: List[Dict[str, Any]], headers: Optional[List[str]] = None, max_rows: int = 50) -> str:
    if not rows:
        return "<div style='color:#777;'>No data</div>"

    cut = rows[:max_rows]
    if headers is None:
        # preserve insertion order from first row
        headers = list(cut[0].keys())

    th = "".join([f"<th style='border:1px solid #ddd;padding:6px;background:#f7f7f7;'>{_esc(h)}</th>" for h in headers])
    body = []
    for r in cut:
        tds = []
        for h in headers:
            v = r.get(h, "")
            tds.append(f"<td style='border:1px solid #ddd;padding:6px;vertical-align:top;'>{_esc(v)}</td>")
        body.append(f"<tr>{''.join(tds)}</tr>")

    return (
        "<div style='overflow:auto;max-height:320px;border:1px solid #eee;border-radius:8px;'>"
        "<table style='border-collapse:collapse;min-width:520px;width:100%;'>"
        f"<thead><tr>{th}</tr></thead>"
        f"<tbody>{''.join(body)}</tbody>"
        "</table>"
        "</div>"
    )


def generate_html_report(
    phase4_result: Dict[str, Any],
    output_html_path: str | Path,
    *,
    input_file_label: Optional[str] = None,
) -> Path:
    """Generate a standalone HTML report file."""

    out_path = Path(output_html_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    status = phase4_result.get("status", "—")
    log_type = phase4_result.get("log_type", "—")
    parser_type = phase4_result.get("parser_type", "—")
    generated_at = phase4_result.get("generated_at", _dt.datetime.utcnow().isoformat(timespec="seconds") + "Z")

    routing = phase4_result.get("routing") or {}
    summary = phase4_result.get("summary") or {}

    anomalies = phase4_result.get("anomalies") or []
    recommendations = phase4_result.get("recommendations") or []
    errors = phase4_result.get("errors") or []

    event_top10 = summary.get("event_summary_top_10") or []
    sev_summary = summary.get("severity_summary") or []
    top_interfaces = summary.get("top_interfaces_10") or []
    top_users = summary.get("top_users_10") or []
    process_stats = summary.get("process_hog_stats") or {}

    # inline simple styling
    css = """
    body { font-family: Arial, Helvetica, sans-serif; margin: 24px; color:#222; }
    .topbar { display:flex; gap:14px; flex-wrap:wrap; align-items:baseline; }
    .badge { padding:6px 10px; border-radius:999px; background:#f2f2f2; border:1px solid #e6e6e6; }
    .grid { display:grid; grid-template-columns: repeat(4, minmax(180px,1fr)); gap:10px; }
    .metric { border:1px solid #eee; border-radius:10px; padding:12px; background:#fff; }
    .metric .k { color:#666; font-size:12px; }
    .metric .v { font-size:18px; font-weight:700; margin-top:6px; }
    .note { color:#666; font-size:13px; margin-top:8px; }
    @media (max-width: 900px){ .grid { grid-template-columns: repeat(2, minmax(180px,1fr)); } }
    """

    # metrics
    total_rows = summary.get("total_rows", "—")
    parsed_events = summary.get("parsed_events", "—")
    unique_interfaces = summary.get("unique_interfaces", "—")
    unique_users = summary.get("unique_users", "—")

    metrics_html = (
        "<div class='grid'>"
        f"<div class='metric'><div class='k'>Total rows</div><div class='v'>{_esc(total_rows)}</div></div>"
        f"<div class='metric'><div class='k'>Parsed events</div><div class='v'>{_esc(parsed_events)}</div></div>"
        f"<div class='metric'><div class='k'>Unique interfaces</div><div class='v'>{_esc(unique_interfaces)}</div></div>"
        f"<div class='metric'><div class='k'>Unique users</div><div class='v'>{_esc(unique_users)}</div></div>"
        "</div>"
    )

    # routing JSON
    routing_json = json.dumps(routing, indent=2, default=str)

    html_doc = f"""<!doctype html>
<html lang='en'>
<head>
<meta charset='utf-8'/>
<meta name='viewport' content='width=device-width, initial-scale=1'/>
<title>Telecom Log Analyzer - Phase 4 Report</title>
<style>{css}</style>
</head>
<body>
  <div class='topbar'>
    <div style='font-size:22px;font-weight:800;'>Telecom Log Analyzer</div>
    <div class='badge'>Phase 4 - Data Analyzer Agent</div>
    <div class='badge'>Status: <b>{_esc(status)}</b></div>
    <div class='badge'>Log type: {_esc(log_type)}</div>
    <div class='badge'>Parser: {_esc(parser_type)}</div>
  </div>

  <div class='note'>Generated at: {_esc(generated_at)}"""

    if input_file_label:
        html_doc += f"<br/>Input: {_esc(input_file_label)}"

    html_doc += "</div>"

    html_doc += metrics_html

    # Summary
    summary_body = (
        "<div>"
        + _table(event_top10, headers=["event_code", "count"], max_rows=10)
        + _table(sev_summary, headers=["severity", "count"], max_rows=10)
        + _table(top_interfaces, headers=["interface", "count"], max_rows=10)
        + _table(top_users, headers=["username", "count"], max_rows=10)
        + (
            "<div style='margin-top:10px;'>"
            "<h3 style='margin:10px 0 6px 0;font-size:15px;'>Process hog stats</h3>"
            f"<pre style='background:#f7f7f7;border:1px solid #eee;border-radius:10px;padding:12px;overflow:auto;'>{_esc(json.dumps(process_stats, indent=2, default=str) or '{}')}</pre>"
            "</div>"
        )
        + "</div>"
    )

    html_doc += _section("Summary (top signals)", summary_body)

    # Anomalies
    anomalies_headers = None
    if anomalies:
        anomalies_headers = list(anomalies[0].keys())

    anomalies_body = _table(anomalies, headers=anomalies_headers, max_rows=80)
    html_doc += _section(f"Anomalies ({len(anomalies)})", anomalies_body)

    # Recommendations
    if recommendations:
        rec_headers = list(recommendations[0].keys())
    else:
        rec_headers = ["issue_type", "recommended_action"]
    rec_body = _table(recommendations, headers=rec_headers, max_rows=80)
    html_doc += _section(f"Recommendations ({len(recommendations)})", rec_body)

    # Errors
    if errors:
        err_body = _table(errors, headers=list(errors[0].keys()), max_rows=20)
        html_doc += _section(f"Errors ({len(errors)})", err_body)

    # Routing
    html_doc += _section(
        "Routing details",
        f"<pre style='background:#f7f7f7;border:1px solid #eee;border-radius:10px;padding:12px;overflow:auto;'>{_esc(routing_json)}</pre>",
    )

    # Raw JSON
    raw_json = json.dumps(phase4_result, indent=2, default=str)
    html_doc += _section(
        "Raw Phase 4 JSON",
        f"<pre style='background:#f7f7f7;border:1px solid #eee;border-radius:10px;padding:12px;overflow:auto;'>{_esc(raw_json)}</pre>",
    )

    html_doc += "</body></html>"

    out_path.write_text(html_doc, encoding="utf-8")
    return out_path

