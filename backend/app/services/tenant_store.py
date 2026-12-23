"""Lightweight SQLite multi-tenancy foundation with tenant_id scoping."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import re
import secrets
import sqlite3
from typing import Any


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return s or "tenant"


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(_db_path())
    c.row_factory = sqlite3.Row
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS tenants (
            tenant_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            api_key TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """
    )
    c.execute(
        "INSERT OR IGNORE INTO tenants (tenant_id, name, api_key, active, created_at) VALUES (?, ?, ?, 1, ?)",
        ("default", "Default Organization", "default-local-key", datetime.now(timezone.utc).isoformat()),
    )
    c.commit()
    return c


def create_tenant(name: str) -> dict[str, Any]:
    tid = f"{_slug(name)}-{secrets.token_hex(3)}"
    key = secrets.token_hex(16)
    now = datetime.now(timezone.utc).isoformat()
    with _conn() as c:
        c.execute(
            "INSERT INTO tenants (tenant_id, name, api_key, active, created_at) VALUES (?, ?, ?, 1, ?)",
            (tid, name.strip(), key, now),
        )
        c.commit()
    return {"tenant_id": tid, "name": name.strip(), "api_key": key, "active": True, "created_at": now}


def list_tenants() -> list[dict[str, Any]]:
    with _conn() as c:
        rows = c.execute("SELECT tenant_id, name, active, created_at FROM tenants ORDER BY created_at ASC").fetchall()
    return [{**dict(r), "active": bool(r["active"])} for r in rows]


def get_tenant_by_key(api_key: str) -> dict[str, Any] | None:
    if not api_key:
        return None
    with _conn() as c:
        row = c.execute(
            "SELECT tenant_id, name, active, created_at FROM tenants WHERE api_key = ? AND active = 1",
            (api_key,),
        ).fetchone()
    return {**dict(row), "active": bool(row["active"])} if row else None


def resolve_tenant_id(x_tenant_id: str | None = None, x_tenant_key: str | None = None) -> str:
    if x_tenant_key:
        t = get_tenant_by_key(x_tenant_key)
        if t:
            return t["tenant_id"]
    if x_tenant_id and x_tenant_id.strip():
        return x_tenant_id.strip()
    return "default"


def scope_events_to_tenant(events: list[dict[str, Any]], tenant_id: str) -> list[dict[str, Any]]:
    tid = (tenant_id or "default").strip()
    return [{**ev, "tenant_id": ev.get("tenant_id") or tid} for ev in events]


def filter_by_tenant(items: list[dict[str, Any]], tenant_id: str) -> list[dict[str, Any]]:
    tid = (tenant_id or "default").strip()
    return [x for x in items if (x.get("tenant_id") or "default") == tid]
