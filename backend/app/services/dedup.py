"""Event deduplication and noise suppression."""

from __future__ import annotations

from typing import Any


def deduplicate_events(events: list[dict[str, Any]], max_groups: int = 200) -> dict[str, Any]:
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for ev in events:
        host = str(ev.get("hostname") or "unknown")
        svc = str(ev.get("service") or ev.get("source") or "system")
        lvl = str(ev.get("level") or ev.get("severity") or "INFO").upper()
        msg = str(ev.get("message") or "").strip()[:180]
        ts = str(ev.get("timestamp") or "")
        key = (host, svc, lvl, msg)
        if key not in groups:
            groups[key] = {
                "hostname": host,
                "service": svc,
                "level": lvl,
                "message": msg,
                "count": 1,
                "first_seen": ts,
                "last_seen": ts,
                "source_ip": str(ev.get("source_ip") or ""),
            }
        else:
            g = groups[key]
            g["count"] += 1
            if ts and (not g["first_seen"] or ts < g["first_seen"]):
                g["first_seen"] = ts
            if ts and ts > g["last_seen"]:
                g["last_seen"] = ts

    items = sorted(groups.values(), key=lambda x: (-x["count"], x["last_seen"]))[:max_groups]
    raw_count = len(events)
    dedup_count = len(items)
    reduction_pct = round(((raw_count - dedup_count) / raw_count) * 100.0, 1) if raw_count > 0 else 0.0
    return {
        "raw_count": raw_count,
        "group_count": dedup_count,
        "suppressed_count": max(0, raw_count - dedup_count),
        "reduction_pct": reduction_pct,
        "groups": items,
    }
