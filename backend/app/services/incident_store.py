"""SQLite persistence for SOC incident triage status and analyst notes."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import sqlite3

VALID_STATUSES = ("open", "investigating", "resolved")


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_triage (
            incident_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            note TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def get_triage_map() -> dict[str, dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT incident_id, status, note, updated_by, updated_at FROM incident_triage"
        ).fetchall()
    return {
        r["incident_id"]: {
            "status": r["status"],
            "note": r["note"],
            "updated_by": r["updated_by"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    }


def set_incident_triage(incident_id: str, status: str, note: str = "", updated_by: str = "analyst") -> dict:
    clean_status = status.strip().lower()
    if clean_status not in VALID_STATUSES:
        raise ValueError(f"Status must be one of: {', '.join(VALID_STATUSES)}")
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO incident_triage (incident_id, status, note, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
            """,
            (incident_id, clean_status, note.strip(), updated_by, now),
        )
        conn.commit()
    return {
        "incident_id": incident_id,
        "status": clean_status,
        "note": note.strip(),
        "updated_by": updated_by,
        "updated_at": now,
    }
