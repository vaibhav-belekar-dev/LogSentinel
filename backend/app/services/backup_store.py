"""SQLite metadata backup and restore bundle."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.app.services.incident_store import get_triage_map, set_incident_triage
from backend.app.services.rules_store import add_rule, list_rules
from backend.app.services.saved_search_store import create_saved_search, list_saved_searches
from backend.app.services.threat_intel import add_threat_ip, list_threat_ips
from backend.app.services.webhook_store import add_webhook, list_webhooks


def export_metadata_backup() -> dict[str, Any]:
    return {
        "backup_version": "1.0",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "rules": list_rules(),
        "saved_searches": list_saved_searches(),
        "threat_ips": list_threat_ips(),
        "webhooks": list_webhooks(),
        "incident_triage": get_triage_map(),
    }


def restore_metadata_backup(bundle: dict[str, Any], restored_by: str = "admin") -> dict[str, int]:
    counts = {"rules": 0, "saved_searches": 0, "threat_ips": 0, "webhooks": 0, "incident_triage": 0}

    existing_rule_titles = {r.get("title") for r in list_rules()}
    for r in bundle.get("rules") or []:
        title = str(r.get("title") or "").strip()
        pattern = str(r.get("pattern") or "").strip()
        if title and pattern and title not in existing_rule_titles:
            try:
                add_rule(
                    title=title,
                    severity=str(r.get("severity") or "high"),
                    pattern=pattern,
                    threshold=int(r.get("threshold") or 1),
                    mitre_id=str(r.get("mitre_id") or ""),
                    mitre_tactic=str(r.get("mitre_tactic") or ""),
                )
                existing_rule_titles.add(title)
                counts["rules"] += 1
            except Exception:
                pass

    existing_searches = {s.get("name") for s in list_saved_searches()}
    for s in bundle.get("saved_searches") or []:
        name = str(s.get("name") or "").strip()
        query = str(s.get("query") or "").strip()
        if name and query and name not in existing_searches:
            try:
                create_saved_search(name=name, query=query, platform=str(s.get("platform") or "all"))
                existing_searches.add(name)
                counts["saved_searches"] += 1
            except Exception:
                pass

    for t in bundle.get("threat_ips") or []:
        ip = str(t.get("ip") or "").strip()
        label = str(t.get("label") or "").strip()
        if ip and label:
            try:
                add_threat_ip(ip=ip, label=label, severity=str(t.get("severity") or "HIGH"), source=str(t.get("source") or "backup"))
                counts["threat_ips"] += 1
            except Exception:
                pass

    existing_wh = {w.get("url") for w in list_webhooks()}
    for w in bundle.get("webhooks") or []:
        name = str(w.get("name") or "").strip()
        url = str(w.get("url") or "").strip()
        if name and url and url not in existing_wh:
            try:
                add_webhook(name=name, url=url, min_severity=str(w.get("min_severity") or "high"))
                existing_wh.add(url)
                counts["webhooks"] += 1
            except Exception:
                pass

    triage_map = bundle.get("incident_triage") or {}
    if isinstance(triage_map, dict):
        for inc_id, info in triage_map.items():
            if not isinstance(info, dict):
                continue
            try:
                set_incident_triage(
                    incident_id=str(inc_id),
                    status=str(info.get("status") or "open"),
                    note=str(info.get("note") or ""),
                    updated_by=restored_by,
                )
                counts["incident_triage"] += 1
            except Exception:
                pass

    return counts
