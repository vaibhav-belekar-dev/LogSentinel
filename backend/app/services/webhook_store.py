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
        record_delivery(url, title, severity, resp.status_code, 200 <= resp.status_code < 300)
        return resp.status_code

_SEV_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
_NOTIFIED_IDS: set[str] = set()

async def notify_incidents(incidents: list[dict], sender=None) -> int:
    hooks = list_webhooks()
    if not hooks or not incidents:
        return 0
    send_fn = sender or dispatch_alert
    sent = 0
    for inc in incidents:
        iid = inc.get("incident_id", "")
        if not iid or iid in _NOTIFIED_IDS:
            continue
        inc_rank = _SEV_RANK.get(str(inc.get("severity", "low")).lower(), 0)
        matched_any = False
        for h in hooks:
            min_rank = _SEV_RANK.get(str(h.get("min_severity", "high")).lower(), 2)
            if inc_rank >= min_rank:
                try:
                    await send_fn(h["url"], inc["title"], inc["severity"], " -> ".join(inc.get("stages", [])))
                    sent += 1
                    matched_any = True
                except Exception:
                    pass
        if matched_any:
            _NOTIFIED_IDS.add(iid)
    return sent


def _deliv_conn() -> sqlite3.Connection:
    db = globals().get("DB_PATH") or os.getenv("META_DB_PATH", "logsentinel_meta.db")
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS webhook_deliveries (
            delivery_id TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            ok INTEGER NOT NULL,
            error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    c.commit()
    return c


def record_delivery(url: str, title: str, severity: str, status_code: int, ok: bool, error: str = "") -> None:
    from datetime import datetime, timezone
    did = f"DLV-{uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc).isoformat()
    try:
        with _deliv_conn() as c:
            c.execute(
                "INSERT INTO webhook_deliveries (delivery_id, url, title, severity, status_code, ok, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (did, url, title, severity, int(status_code), 1 if ok else 0, error[:200], now),
            )
            c.commit()
    except Exception:
        pass


def list_deliveries(limit: int = 50) -> list[dict]:
    with _deliv_conn() as c:
        rows = c.execute("SELECT * FROM webhook_deliveries ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["ok"] = bool(d.get("ok"))
        out.append(d)
    return out
