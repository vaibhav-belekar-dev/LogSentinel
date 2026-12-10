"""SQLite audit trail for SOC and admin security actions."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import sqlite3


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def record_audit(actor: str, action: str, target: str = "", details: str = "") -> dict:
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor, action, target, details, now),
        )
        conn.commit()
        row_id = cur.lastrowid
    return {
        "id": row_id,
        "actor": actor,
        "action": action,
        "target": target,
        "details": details,
        "created_at": now,
    }


def list_audit_logs(limit: int = 100) -> list[dict]:
    safe_limit = max(1, min(int(limit), 500))
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, actor, action, target, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in rows]
