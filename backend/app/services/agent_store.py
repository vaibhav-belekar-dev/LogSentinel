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
    cols = [r[1] for r in c.execute('PRAGMA table_info(agents)').fetchall()]
    if 'revoked' not in cols:
        c.execute('ALTER TABLE agents ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0')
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
        row = c.execute("SELECT agent_id, hostname, platform FROM agents WHERE api_key = ? AND COALESCE(revoked, 0) = 0", (api_key,)).fetchone()
    return dict(row) if row else None


def enrich_agent_status(agent: dict, offline_after_seconds: int = 120) -> dict:
    from datetime import datetime, timezone
    ts_str = agent.get("last_seen") or agent.get("updated_at") or agent.get("registered_at") or ""
    status = "offline"
    seconds_ago = None
    if ts_str:
        try:
            dt = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = (datetime.now(timezone.utc) - dt).total_seconds()
            seconds_ago = max(0, int(delta))
            if delta <= offline_after_seconds:
                status = "online"
        except Exception:
            pass
    enriched = dict(agent)
    enriched["status"] = status
    enriched["seconds_since_seen"] = seconds_ago
    return enriched


def update_agent_heartbeat(host: str, platform: str = "linux") -> dict:
    from datetime import datetime, timezone
    import os
    import sqlite3
    import uuid

    now = datetime.now(timezone.utc).isoformat()
    agents = _orig_list_agents()
    matched = next((a for a in agents if a.get("host") == host or a.get("hostname") == host), None)

    db = globals().get("DB_PATH") or os.getenv("META_DB_PATH", "logsentinel_meta.db")
    with sqlite3.connect(db) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(agents)").fetchall()]
        if matched and "agent_id" in matched:
            if "last_seen" in cols:
                conn.execute("UPDATE agents SET last_seen = ? WHERE agent_id = ?", (now, matched["agent_id"]))
                conn.commit()
            matched["last_seen"] = now
            return enrich_agent_status(matched)

        row_data = {}
        for col in cols:
            if col == "agent_id":
                row_data[col] = f"agt-{uuid.uuid4().hex[:10]}"
            elif col in ("host", "hostname"):
                row_data[col] = host
            elif col == "platform":
                row_data[col] = platform
            elif col in ("last_seen", "registered_at", "created_at", "updated_at"):
                row_data[col] = now
            elif col == "api_key":
                row_data[col] = ""
        if row_data:
            placeholders = ", ".join(["?"] * len(row_data))
            col_names = ", ".join(row_data.keys())
            conn.execute(f"INSERT INTO agents ({col_names}) VALUES ({placeholders})", list(row_data.values()))
            conn.commit()
            return enrich_agent_status(row_data)

    return enrich_agent_status({"host": host, "platform": platform, "last_seen": now})


_orig_list_agents = list_agents


def list_agents() -> list[dict]:
    return [enrich_agent_status(a) for a in _orig_list_agents()]

def rotate_agent_key(agent_id: str) -> dict | None:
    new_key = secrets.token_hex(16)
    with _conn() as c:
        cur = c.execute(
            'UPDATE agents SET api_key = ?, revoked = 0 WHERE agent_id = ?',
            (new_key, agent_id),
        )
        if cur.rowcount == 0:
            return None
        row = c.execute(
            'SELECT agent_id, hostname, platform, registered_at FROM agents WHERE agent_id = ?',
            (agent_id,),
        ).fetchone()
    out = dict(row)
    out['api_key'] = new_key
    out['revoked'] = 0
    return out

def revoke_agent(agent_id: str) -> bool:
    with _conn() as c:
        cur = c.execute('UPDATE agents SET revoked = 1, api_key = ? WHERE agent_id = ?', ('', agent_id))
        return cur.rowcount > 0
