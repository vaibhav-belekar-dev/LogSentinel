"""Dual-mode metadata database adapter: PostgreSQL when DATABASE_URL is set, SQLite fallback."""

from __future__ import annotations

import os
import sqlite3
from typing import Any


def database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def is_postgres(url: str | None = None) -> bool:
    u = (url if url is not None else database_url()).lower()
    return u.startswith("postgres://") or u.startswith("postgresql://")


def db_backend(url: str | None = None) -> str:
    if is_postgres(url):
        try:
            import psycopg  # type: ignore  # noqa: F401
            return "postgres"
        except ImportError:
            return "sqlite"
    return "sqlite"


def placeholder(url: str | None = None) -> str:
    return "%s" if db_backend(url) == "postgres" else "?"


def connect(sqlite_path: str | None = None, url: str | None = None) -> Any:
    if db_backend(url) == "postgres":
        import psycopg  # type: ignore
        return psycopg.connect(url if url is not None else database_url())
    path = sqlite_path or os.getenv("META_DB_PATH", "logsentinel_meta.db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn
