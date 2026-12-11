import re
from collections import defaultdict
from typing import Any

def correlate_events(events: list[dict[str, Any]], custom_rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    incidents: list[dict[str, Any]] = []
    by_user_host: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for ev in events:
        user = ev.get("username") or ""
        host = ev.get("hostname") or "unknown"
        ip = ev.get("source_ip") or ""
        if user:
            by_user_host[(host, user)].append(ev)
        if ip:
            by_ip[ip].append(ev)

    for (host, user), evs in by_user_host.items():
        msgs = [(e.get("message") or "").lower() for e in evs]
        orig_ids = {str(e.get("original_event_id") or "") for e in evs}
        has_fail = any("failed password" in m or "authentication failure" in m for m in msgs) or "4625" in orig_ids
        has_ok = any("accepted password" in m or "accepted publickey" in m for m in msgs) or "4624" in orig_ids
        has_priv = any("sudo:" in m for m in msgs) or "4672" in orig_ids

        if has_fail and has_ok:
            sev = "critical" if has_priv else "high"
            stages = ["Failed Logins", "Successful Login"] + (["Privilege Escalation"] if has_priv else [])
            mitre = ["T1110 Brute Force", "T1078 Valid Accounts"] + (["T1548 Abuse Elevation"] if has_priv else [])
            incidents.append({
                "incident_id": f"INC-COMP-{host}-{user}",
                "title": f"Potential Account Compromise: {user}@{host}",
                "severity": sev, "stages": stages, "mitre": mitre,
                "event_count": len(evs), "evidence": [e.get("message", "") for e in evs[:5]],
            })

    for ip, evs in by_ip.items():
        sources = {e.get("source") for e in evs}
        if "auth" in sources and "nginx" in sources:
            incidents.append({
                "incident_id": f"INC-MULTI-{ip}",
                "title": f"Multi-Vector Activity (Web + SSH) from {ip}",
                "severity": "high", "stages": ["Web Probing", "Auth Targeting"],
                "mitre": ["T1595 Active Scanning", "T1110 Brute Force"],
                "event_count": len(evs), "evidence": [e.get("message", "") for e in evs[:5]],
            })

    for rule in custom_rules or []:
        if rule.get("enabled") is False:
            continue
        try:
            rx = re.compile(rule["pattern"])
        except re.error:
            continue
        matched = [e for e in events if rx.search(f"{e.get('message','')} {e.get('raw_event','')}")]
        if len(matched) >= int(rule.get("threshold", 1)):
            mitre_tag = f"{rule.get('mitre_id', '')} {rule.get('mitre_tactic', '')}".strip()
            incidents.append({
                "incident_id": f"INC-{rule['rule_id']}",
                "title": f"Custom Rule: {rule['title']}",
                "severity": rule.get("severity", "high"),
                "stages": [f"Pattern: {rule['pattern']}"],
                "mitre": [mitre_tag] if mitre_tag else ["Custom Rule"],
                "event_count": len(matched),
                "evidence": [e.get("message", "") for e in matched[:5]],
            })

    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    incidents.sort(key=lambda i: (rank.get(i["severity"], 9), -i["event_count"]))
    return incidents