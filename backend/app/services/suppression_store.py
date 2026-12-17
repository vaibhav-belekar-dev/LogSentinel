"""Alert suppression rules and maintenance windows."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import sqlite3
from typing import Any
from uuid import uuid4


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(_db_path())
    c.row_factory = sqlite3.Row
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS suppressions (
            suppression_id TEXT PRIMARY KEY,
            scope TEXT NOT NULL,
            value TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL
        )
        """
    )
    c.commit()
    return c


def add_suppression(scope: str, value: str, reason: str = "", expires_at: str = "", created_by: str = "admin") -> dict[str, Any]:
    clean_scope = scope.strip().lower()
    if clean_scope not in {"host", "ip", "rule", "keyword"}:
        raise ValueError("scope must be host, ip, rule, or keyword")
    clean_val = value.strip()
    if not clean_val:
        raise ValueError("value is required")
    sid = f"SUP-{uuid4().hex[:6].upper()}"
    now = datetime.now(timezone.utc).isoformat()
    with _conn() as c:
        c.execute(
            "INSERT INTO suppressions (suppression_id, scope, value, reason, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (sid, clean_scope, clean_val, reason.strip(), expires_at.strip(), created_by, now),
        )
        c.commit()
    return {
        "suppression_id": sid,
        "scope": clean_scope,
        "value": clean_val,
        "reason": reason.strip(),
        "expires_at": expires_at.strip(),
        "created_by": created_by,
        "created_at": now,
    }


def list_suppressions() -> list[dict[str, Any]]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM suppressions ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def delete_suppression(suppression_id: str) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM suppressions WHERE suppression_id = ?", (suppression_id.strip(),))
        c.commit()
    return cur.rowcount > 0


def is_incident_suppressed(incident: dict[str, Any], suppressions: list[dict[str, Any]]) -> bool:
    if not suppressions:
        return False
    now_iso = datetime.now(timezone.utc).isoformat()
    blob = f"{incident.get('incident_id', '')} {incident.get('title', '')} {' '.join(incident.get('stages', []))}".lower()
    for s in suppressions:
        exp = str(s.get("expires_at") or "").strip()
        if exp and exp < now_iso:
            continue
        val = str(s.get("value") or "").strip().lower()
        if val and val in blob:
            return True
    return False


def filter_suppressed_incidents(incidents: list[dict[str, Any]], suppressions: list[dict[str, Any]] | None = None) -> tuple[list[dict[str, Any]], int]:
    active = suppressions if suppressions is not None else list_suppressions()
    kept = [inc for inc in incidents if not is_incident_suppressed(inc, active)]
    return kept, max(0, len(incidents) - len(kept))
