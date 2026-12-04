import os, sqlite3
from uuid import uuid4
import httpx

DB_PATH = os.getenv("META_DB_PATH", "logsentinel_meta.db")

def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("""
        CREATE TABLE IF NOT EXISTS webhooks (
            webhook_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            min_severity TEXT NOT NULL DEFAULT 'high'
        )
    """)
    return c

def add_webhook(name: str, url: str, min_severity: str = "high") -> dict:
    wid = f"WH-{uuid4().hex[:6].upper()}"
    sev = min_severity.lower()
    with _conn() as c:
        c.execute("INSERT INTO webhooks (webhook_id, name, url, min_severity) VALUES (?, ?, ?, ?)", (wid, name, url, sev))
    return {"webhook_id": wid, "name": name, "url": url, "min_severity": sev}

def list_webhooks() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM webhooks").fetchall()]

def delete_webhook(webhook_id: str) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM webhooks WHERE webhook_id = ?", (webhook_id,))
    return cur.rowcount > 0

async def dispatch_alert(url: str, title: str, severity: str, details: str = "") -> int:
    msg = f"[LogSentinel {severity.upper()}] {title}" + (f" — {details}" if details else "")
    async with httpx.AsyncClient(timeout=4.0) as client:
        resp = await client.post(url, json={"content": msg, "text": msg, "severity": severity, "title": title})
        return resp.status_code