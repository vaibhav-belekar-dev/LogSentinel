"""SOC shift summary report generator (JSON & Markdown)."""

from __future__ import annotations

from datetime import datetime, timezone


def build_soc_report(
    summary: dict,
    incidents: list[dict],
    agents: list[dict],
    platform: str = "all",
) -> dict:
    generated_at = datetime.now(timezone.utc).isoformat()
    total_events = int(summary.get("total", summary.get("total_events", 0)) or 0)
    online_agents = sum(1 for a in agents if a.get("status") == "online")

    lines = [
        f"# LogSentinel SIEM - SOC Shift Report ({platform.upper()})",
        f"- **Generated (UTC):** {generated_at}",
        f"- **Total Events:** {total_events}",
        f"- **Correlated Incidents:** {len(incidents)}",
        f"- **Connected Agents:** {online_agents} online / {len(agents)} total",
        "",
        "## Correlated Incidents",
    ]

    if not incidents:
        lines.append("- No correlated incidents detected.")
    else:
        for inc in incidents:
            title = inc.get("title") or inc.get("id") or "Incident"
            sev = inc.get("severity", "HIGH")
            mitre = inc.get("mitre_id") or "-"
            status = inc.get("status", "open")
            note = inc.get("note", "")
            note_part = f" - Note: {note}" if note else ""
            lines.append(f"- **[{sev}] {title}** (`{mitre}`) | Status: `{status}`{note_part}")

    lines.append("")
    lines.append("## Registered Agents")
    if not agents:
        lines.append("- No agents registered.")
    else:
        for ag in agents:
            host = ag.get("hostname") or ag.get("host") or "unknown"
            plat = ag.get("platform", "linux")
            st = ag.get("status", "offline")
            lines.append(f"- **{host}** (`{plat}`) - `{st}`")

    return {
        "generated_at": generated_at,
        "platform": platform,
        "total_events": total_events,
        "incident_count": len(incidents),
        "online_agents": online_agents,
        "total_agents": len(agents),
        "incidents": incidents,
        "agents": agents,
        "markdown": "\n".join(lines) + "\n",
    }
