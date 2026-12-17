"""Standalone printable HTML incident and SOC shift report builder."""

from __future__ import annotations

from datetime import datetime, timezone
import html
from typing import Any


def build_html_report(
    events: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    hosts: list[dict[str, Any]],
    agents: list[dict[str, Any]],
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    err_cnt = sum(1 for e in events if str(e.get("level") or e.get("severity") or "").upper() in {"ERROR", "FATAL", "HIGH", "CRITICAL"})

    inc_rows = "".join(
        f"<tr><td>{html.escape(str(i.get('incident_id', '')))}</td>"
        f"<td>{html.escape(str(i.get('title', '')))}</td>"
        f"<td><b>{html.escape(str(i.get('severity', '')).upper())}</b></td>"
        f"<td>{html.escape(', '.join(str(m) for m in (i.get('mitre') or [])))}</td>"
        f"<td>{int(i.get('event_count', 0))}</td></tr>"
        for i in incidents
    ) or "<tr><td colspan='5'>No active correlated incidents.</td></tr>"

    host_rows = "".join(
        f"<tr><td>{html.escape(str(h.get('hostname', '')))}</td>"
        f"<td>{html.escape(str(h.get('platform', '')))}</td>"
        f"<td>{int(h.get('event_count', 0))}</td>"
        f"<td><b>{int(h.get('risk_score', 0))} ({html.escape(str(h.get('risk_level', 'LOW')))})</b></td></tr>"
        for h in hosts[:15]
    ) or "<tr><td colspan='4'>No hosts indexed yet.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>LogSentinel SOC Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 28px; color: #0f172a; background: #ffffff; }}
  h1 {{ margin: 0 0 4px; font-size: 22px; }}
  .meta {{ color: #64748b; font-size: 12px; margin-bottom: 18px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; }}
  .kpi .lbl {{ font-size: 11px; color: #64748b; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 12.5px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>LogSentinel SIEM - SOC Shift Report</h1>
  <div class="meta">Generated: {html.escape(now)}</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Events Analyzed</div><div class="val">{len(events)}</div></div>
    <div class="kpi"><div class="lbl">Error / Critical</div><div class="val">{err_cnt}</div></div>
    <div class="kpi"><div class="lbl">Active Incidents</div><div class="val">{len(incidents)}</div></div>
    <div class="kpi"><div class="lbl">Registered Agents</div><div class="val">{len(agents)}</div></div>
  </div>
  <h2>Correlated Incidents</h2>
  <table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>MITRE</th><th>Events</th></tr></thead><tbody>{inc_rows}</tbody></table>
  <h2>Host Risk Inventory</h2>
  <table><thead><tr><th>Hostname</th><th>Platform</th><th>Events</th><th>Risk Score</th></tr></thead><tbody>{host_rows}</tbody></table>
</body>
</html>"""
