import os, secrets, sqlite3
from datetime import datetime, timezone
from uuid import uuid4

DB_PATH = os.getenv("META_DB_PATH", "logsentinel_meta.db")

def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            platform TEXT NOT NULL,
            api_key TEXT NOT NULL,
            registered_at TEXT NOT NULL
        )
    """)
    return c

def register_agent(hostname: str, platform: str) -> dict:
    agent_id = f"{platform.lower()}-{uuid4().hex[:8]}"
    api_key = secrets.token_hex(16)
    now = datetime.now(timezone.utc).isoformat()
    with _conn() as c:
        c.execute(
            "INSERT INTO agents (agent_id, hostname, platform, api_key, registered_at) VALUES (?, ?, ?, ?, ?)",
            (agent_id, hostname, platform.lower(), api_key, now),
        )
    return {"agent_id": agent_id, "hostname": hostname, "platform": platform.lower(), "api_key": api_key, "registered_at": now}

def list_agents() -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT agent_id, hostname, platform, registered_at FROM agents ORDER BY registered_at DESC").fetchall()
    return [dict(r) for r in rows]
def verify_api_key(api_key: str) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT agent_id, hostname, platform FROM agents WHERE api_key = ?", (api_key,)).fetchone()
    return dict(row) if row else None
