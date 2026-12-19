"""Persistent schedule configuration for automated retention & shift digests."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import sqlite3
from typing import Any


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(_db_path())
    c.row_factory = sqlite3.Row
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS scheduler_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            retention_enabled INTEGER NOT NULL DEFAULT 0,
            keep_days INTEGER NOT NULL DEFAULT 30,
            digest_enabled INTEGER NOT NULL DEFAULT 0,
            digest_interval_hours INTEGER NOT NULL DEFAULT 24,
            last_retention_run TEXT NOT NULL DEFAULT '',
            last_digest_run TEXT NOT NULL DEFAULT ''
        )
        """
    )
    c.execute("INSERT OR IGNORE INTO scheduler_config (id) VALUES (1)")
    c.commit()
    return c


def get_scheduler_config() -> dict[str, Any]:
    with _conn() as c:
        row = c.execute("SELECT * FROM scheduler_config WHERE id = 1").fetchone()
    d = dict(row)
    d["retention_enabled"] = bool(d.get("retention_enabled"))
    d["digest_enabled"] = bool(d.get("digest_enabled"))
    d.pop("id", None)
    return d


def update_scheduler_config(payload: dict[str, Any]) -> dict[str, Any]:
    cur = get_scheduler_config()
    ret_en = int(bool(payload.get("retention_enabled", cur["retention_enabled"])))
    keep_days = max(1, int(payload.get("keep_days", cur["keep_days"])))
    dig_en = int(bool(payload.get("digest_enabled", cur["digest_enabled"])))
    dig_hrs = max(1, int(payload.get("digest_interval_hours", cur["digest_interval_hours"])))
    with _conn() as c:
        c.execute(
            """
            UPDATE scheduler_config
            SET retention_enabled = ?, keep_days = ?, digest_enabled = ?, digest_interval_hours = ?
            WHERE id = 1
            """,
            (ret_en, keep_days, dig_en, dig_hrs),
        )
        c.commit()
    return get_scheduler_config()


def mark_job_run(job: str) -> None:
    col = "last_retention_run" if job == "retention" else "last_digest_run"
    now = datetime.now(timezone.utc).isoformat()
    with _conn() as c:
        c.execute(f"UPDATE scheduler_config SET {col} = ? WHERE id = 1", (now,))
        c.commit()

def is_job_due(job: str, cfg: dict[str, Any] | None = None, now: datetime | None = None) -> bool:
    """Return True when an enabled scheduled job is past its interval."""
    c = cfg if cfg is not None else get_scheduler_config()
    ref = now if now is not None else datetime.now(timezone.utc)
    if job == 'retention':
        if not c.get('retention_enabled'):
            return False
        last = c.get('last_retention_run') or ''
        interval_h = 24
    else:
        if not c.get('digest_enabled'):
            return False
        last = c.get('last_digest_run') or ''
        interval_h = max(1, int(c.get('digest_interval_hours', 24)))
    if not last:
        return True
    try:
        prev = datetime.fromisoformat(last.replace('Z', '+00:00'))
        if prev.tzinfo is None:
            prev = prev.replace(tzinfo=timezone.utc)
        return (ref - prev).total_seconds() >= interval_h * 3600
    except ValueError:
        return True
