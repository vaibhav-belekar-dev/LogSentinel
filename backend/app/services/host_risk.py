"""Asset inventory and host risk scoring."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def _risk_level(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def build_host_risk_inventory(
    events: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    agents: list[dict[str, Any]],
    threat_ips: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    bad_ips = {str(t.get("ip") or "") for t in threat_ips if t.get("ip")}
    by_host: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "hostname": "",
            "platform": "unknown",
            "status": "unknown",
            "event_count": 0,
            "error_count": 0,
            "critical_count": 0,
            "incident_count": 0,
            "malicious_ip_hits": 0,
            "source_ips": set(),
            "last_seen": "",
        }
    )

    for a in agents:
        host = str(a.get("hostname") or a.get("host") or "").strip()
        if not host:
            continue
        entry = by_host[host]
        entry["hostname"] = host
        entry["platform"] = str(a.get("platform") or "unknown")
        entry["status"] = str(a.get("status") or "offline")
        if a.get("last_seen"):
            entry["last_seen"] = str(a.get("last_seen"))

    for ev in events:
        host = str(ev.get("hostname") or "unknown").strip() or "unknown"
        entry = by_host[host]
        entry["hostname"] = host
        if entry["platform"] == "unknown" and ev.get("platform"):
            entry["platform"] = str(ev["platform"])
        entry["event_count"] += 1
        lvl = str(ev.get("level") or ev.get("severity") or "").upper()
        if lvl in ("CRITICAL", "FATAL"):
            entry["critical_count"] += 1
        elif lvl in ("HIGH", "ERROR"):
            entry["error_count"] += 1
        ip = str(ev.get("source_ip") or "").strip()
        if ip:
            entry["source_ips"].add(ip)
            if ip in bad_ips:
                entry["malicious_ip_hits"] += 1
        ts = str(ev.get("timestamp") or "")
        if ts and ts > entry["last_seen"]:
            entry["last_seen"] = ts

    for inc in incidents:
        title = str(inc.get("title") or "")
        for host, entry in by_host.items():
            if host != "unknown" and host in title:
                entry["incident_count"] += 1

    rows: list[dict[str, Any]] = []
    for entry in by_host.values():
        score = min(
            100,
            entry["critical_count"] * 20
            + entry["error_count"] * 5
            + entry["incident_count"] * 25
            + entry["malicious_ip_hits"] * 15
            + (10 if entry["status"] == "offline" else 0),
        )
        rows.append(
            {
                "hostname": entry["hostname"],
                "platform": entry["platform"],
                "status": entry["status"],
                "event_count": entry["event_count"],
                "error_count": entry["error_count"],
                "critical_count": entry["critical_count"],
                "incident_count": entry["incident_count"],
                "malicious_ip_hits": entry["malicious_ip_hits"],
                "unique_ips": len(entry["source_ips"]),
                "last_seen": entry["last_seen"],
                "risk_score": score,
                "risk_level": _risk_level(score),
            }
        )

    rows.sort(key=lambda r: (-r["risk_score"], -r["event_count"], r["hostname"]))
    return rows
