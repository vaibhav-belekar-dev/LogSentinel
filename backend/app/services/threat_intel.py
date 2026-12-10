"""IP classification and threat-intel watchlist enrichment."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
import re
import sqlite3

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_ips (
            ip TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def seed_default_threat_ips() -> None:
    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM threat_ips").fetchone()[0]
        if count > 0:
            return
        now = datetime.now(timezone.utc).isoformat()
        defaults = [
            ("185.220.101.5", "Tor Exit / SSH Scanner", "HIGH", "builtin"),
            ("45.155.205.233", "Brute-Force Botnet", "CRITICAL", "builtin"),
            ("198.51.100.99", "Simulated C2 Endpoint", "CRITICAL", "builtin"),
        ]
        for ip, label, sev, src in defaults:
            conn.execute(
                "INSERT INTO threat_ips (ip, label, severity, source, created_at) VALUES (?, ?, ?, ?, ?)",
                (ip, label, sev, src, now),
            )
        conn.commit()


def list_threat_ips() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT ip, label, severity, source, created_at FROM threat_ips ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def add_threat_ip(ip: str, label: str, severity: str = "HIGH", source: str = "manual") -> dict:
    clean_ip = str(ipaddress.ip_address(ip.strip()))
    clean_label = label.strip()
    if not clean_label:
        raise ValueError("Label is required")
    clean_sev = severity.strip().upper() or "HIGH"
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO threat_ips (ip, label, severity, source, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                label = excluded.label,
                severity = excluded.severity,
                source = excluded.source
            """,
            (clean_ip, clean_label, clean_sev, source, now),
        )
        conn.commit()
    return {"ip": clean_ip, "label": clean_label, "severity": clean_sev, "source": source, "created_at": now}


def delete_threat_ip(ip: str) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM threat_ips WHERE ip = ?", (ip.strip(),))
        conn.commit()
    return cur.rowcount > 0


def classify_ip(ip: str) -> dict:
    clean = ip.strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return {"ip": clean, "scope": "invalid", "is_malicious": False}

    if addr.is_loopback:
        scope = "loopback"
    elif addr.is_private:
        scope = "private"
    else:
        scope = "public"

    with _connect() as conn:
        row = conn.execute(
            "SELECT label, severity, source FROM threat_ips WHERE ip = ?",
            (str(addr),),
        ).fetchone()

    result = {"ip": str(addr), "scope": scope, "is_malicious": bool(row)}
    if row:
        result["threat_label"] = row["label"]
        result["threat_severity"] = row["severity"]
        result["threat_source"] = row["source"]
    return result


def enrich_event_ips(event: dict) -> dict:
    out = dict(event)
    candidate = str(out.get("source_ip") or "").strip()
    if not candidate:
        m = IPV4_RE.search(str(out.get("message") or ""))
        if m:
            candidate = m.group(0)
    if not candidate:
        return out
    info = classify_ip(candidate)
    out["source_ip"] = info["ip"]
    out["ip_scope"] = info["scope"]
    if info["is_malicious"]:
        out["threat_intel"] = {
            "label": info.get("threat_label", ""),
            "severity": info.get("threat_severity", "HIGH"),
        }
    return out
