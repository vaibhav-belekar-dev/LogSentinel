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



_ASN_PREFIXES: list[tuple[str, str, str, str]] = [
    ("127.0.0.0/8", "LOCAL", "Loopback", "Localhost"),
    ("10.0.0.0/8", "RFC1918", "Private LAN", "Internal"),
    ("172.16.0.0/12", "RFC1918", "Private LAN", "Internal"),
    ("192.168.0.0/16", "RFC1918", "Private LAN", "Internal"),
    ("192.0.2.0/24", "RFC5737", "TEST-NET-1", "Simulated"),
    ("198.51.100.0/24", "RFC5737", "TEST-NET-2", "Simulated"),
    ("203.0.113.0/24", "RFC5737", "TEST-NET-3", "Simulated"),
    ("185.220.101.0/24", "AS205100", "Tor Exit Relay", "DE / EU"),
    ("45.155.205.0/24", "AS209588", "High-Risk Hosting", "NL / EU"),
    ("1.1.1.0/24", "AS13335", "Cloudflare", "Global Anycast"),
    ("8.8.8.0/24", "AS15169", "Google LLC", "US / Global"),
    ("8.8.4.0/24", "AS15169", "Google LLC", "US / Global"),
]


def lookup_asn_region(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return {"asn": "INVALID", "org": "Invalid IP", "region": "Unknown"}
    for cidr, asn, org, region in _ASN_PREFIXES:
        if addr in ipaddress.ip_network(cidr):
            return {"asn": asn, "org": org, "region": region}
    if addr.is_private:
        return {"asn": "PRIVATE", "org": "Private Network", "region": "Internal"}
    return {"asn": "PUBLIC", "org": "External Network", "region": "Internet"}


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

    asn_info = lookup_asn_region(str(addr))
    result = {"ip": str(addr), "scope": scope, "is_malicious": bool(row), **asn_info}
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
