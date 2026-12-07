"""SQLite persistence for saved SIEM investigation queries."""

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
        CREATE TABLE IF NOT EXISTS saved_searches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            query TEXT NOT NULL,
            platform TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def seed_default_searches() -> None:
    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM saved_searches").fetchone()[0]
        if count > 0:
            return
        now = datetime.now(timezone.utc).isoformat()
        defaults = [
            ("Failed SSH Logins", "Failed password", "linux"),
            ("Windows Logon Failures (4625)", "4625", "windows"),
            ("Errors & Fatals", "ERROR", "all"),
        ]
        for name, query, platform in defaults:
            conn.execute(
                "INSERT INTO saved_searches (name, query, platform, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
                (name, query, platform, "system", now),
            )
        conn.commit()


def list_saved_searches() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, name, query, platform, created_by, created_at FROM saved_searches ORDER BY id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def create_saved_search(name: str, query: str, platform: str = "all", created_by: str = "analyst") -> dict:
    clean_name = name.strip()
    clean_query = query.strip()
    clean_plat = platform.strip().lower()
    if not clean_name or not clean_query:
        raise ValueError("Name and query are required")
    if clean_plat not in ("all", "windows", "linux"):
        clean_plat = "all"
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO saved_searches (name, query, platform, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (clean_name, clean_query, clean_plat, created_by, now),
        )
        conn.commit()
        row_id = cur.lastrowid
    return {
        "id": row_id,
        "name": clean_name,
        "query": clean_query,
        "platform": clean_plat,
        "created_by": created_by,
        "created_at": now,
    }


def delete_saved_search(search_id: int) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM saved_searches WHERE id = ?", (search_id,))
        conn.commit()
    return cur.rowcount > 0
