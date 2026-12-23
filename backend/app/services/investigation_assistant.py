"""Zero-cost local SOC investigation assistant that explains incidents using playbook context."""

from __future__ import annotations

from typing import Any

from backend.app.services.playbook_store import get_playbook


_SEV_SCORE = {"critical": 95, "high": 80, "medium": 55, "low": 25, "info": 10}


def explain_incident(incident: dict[str, Any]) -> dict[str, Any]:
    title = str(incident.get("title") or "Security Incident").strip()
    sev = str(incident.get("severity") or "medium").lower()
    host = str(incident.get("hostname") or incident.get("host") or "").strip()
    ip = str(incident.get("source_ip") or incident.get("src_ip") or "").strip()
    user = str(incident.get("username") or "").strip()
    stages = incident.get("stages") or []
    mitre = str(incident.get("mitre_technique") or incident.get("mitre_id") or "").strip()
    ev_count = int(incident.get("event_count") or incident.get("count") or len(stages) or 1)

    base = _SEV_SCORE.get(sev, 50)
    score = min(100, base + (5 if len(stages) >= 3 else 0) + (5 if ev_count >= 10 else 0))

    pb = get_playbook(mitre) if mitre else None
    actions = list((pb or {}).get("steps") or [])
    if not actions:
        actions = [
            "Inspect the raw events tied to this incident in chronological order.",
            "Verify whether the source IP and user account are expected for this host.",
        ]
    if ip:
        actions.append(f"Check threat intel and consider blocking or rate-limiting {ip} if unauthorized.")
    if score >= 80 and host:
        actions.append(f"Consider isolating {host} from sensitive internal segments until triage completes.")

    pivots: list[str] = []
    if ip:
        pivots.append(f"ip:{ip}")
    if host:
        pivots.append(f"host:{host}")
    if user:
        pivots.append(f"user:{user}")

    stage_txt = f" across stages ({' -> '.join(str(s) for s in stages)})" if stages else ""
    where_txt = f" on host {host}" if host else ""
    who_txt = f" involving account {user}" if user else ""
    ip_txt = f" from source IP {ip}" if ip else ""

    summary = (
        f"'{title}' ({sev.upper()}, {ev_count} events){where_txt}{who_txt}{ip_txt}{stage_txt}. "
        f"Correlated activity exceeds single-event noise thresholds and warrants analyst review."
    )

    fp_checks = [
        "Does this match a scheduled vulnerability scan, penetration test, or admin maintenance window?",
        "Was the source IP originating from a known corporate VPN, jump host, or CI runner?",
        "Did the account legitimately fail a password shortly before a valid login?",
    ]

    return {
        "incident_id": str(incident.get("incident_id") or incident.get("id") or ""),
        "title": title,
        "risk_level": "critical" if score >= 90 else ("high" if score >= 75 else ("medium" if score >= 45 else "low")),
        "risk_score": score,
        "summary": summary,
        "mitre_technique": mitre or "N/A",
        "playbook_title": (pb or {}).get("title") or "",
        "recommended_actions": actions,
        "false_positive_checks": fp_checks,
        "pivot_queries": pivots,
    }
