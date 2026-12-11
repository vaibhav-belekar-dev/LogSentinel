import os, re, sqlite3
from uuid import uuid4

DB_PATH = os.getenv("META_DB_PATH", "logsentinel_meta.db")

def _ensure_rule_columns(c: sqlite3.Connection) -> None:
    for ddl in (
        "ALTER TABLE custom_rules ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE custom_rules ADD COLUMN mitre_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE custom_rules ADD COLUMN mitre_tactic TEXT NOT NULL DEFAULT ''",
    ):
        try:
            c.execute(ddl)
        except Exception:
            pass


def _conn() -> sqlite3.Connection:
    db = globals().get("DB_PATH") or os.getenv("META_DB_PATH", "logsentinel_meta.db")
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    c.execute("""
        CREATE TABLE IF NOT EXISTS custom_rules (
            rule_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            pattern TEXT NOT NULL,
            threshold INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            mitre_id TEXT NOT NULL DEFAULT '',
            mitre_tactic TEXT NOT NULL DEFAULT ''
        )
    """)
    _ensure_rule_columns(c)
    return c

def add_rule(title: str, severity: str, pattern: str, threshold: int = 1, mitre_id: str = "", mitre_tactic: str = "") -> dict:
    from backend.app.services.mitre_matrix import infer_mitre_mapping
    re.compile(pattern)
    rid = f"RULE-{uuid4().hex[:6].upper()}"
    sev = severity.lower()
    mid = mitre_id.strip().upper()
    mtac = mitre_tactic.strip()
    if not mid:
        mid, auto_tac = infer_mitre_mapping(title, pattern)
        if not mtac:
            mtac = auto_tac
    with _conn() as c:
        c.execute(
            "INSERT INTO custom_rules (rule_id, title, severity, pattern, threshold, enabled, mitre_id, mitre_tactic) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
            (rid, title, sev, pattern, threshold, mid, mtac),
        )
    return {"rule_id": rid, "title": title, "severity": sev, "pattern": pattern, "threshold": threshold, "enabled": True, "mitre_id": mid, "mitre_tactic": mtac}

def list_rules() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM custom_rules").fetchall()]

def delete_rule(rule_id: str) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM custom_rules WHERE rule_id = ?", (rule_id,))
    return cur.rowcount > 0

DEFAULT_RULES = [
    ("RULE-WIN-PS", "Encoded PowerShell Execution", "critical", r"(?i)(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{12,}", 1),
    ("RULE-WIN-CRED", "Credential Dumping Indicator (Mimikatz/LSASS)", "critical", r"(?i)(?:mimikatz|sekurlsa|lsass\.dmp)", 1),
    ("RULE-LIN-REV", "Linux Interactive Reverse Shell", "critical", r"(?i)(?:bash\s+-i|/dev/tcp/|nc\s+-e\s+/bin/)", 1),
    ("RULE-LIN-SUID", "SUID Privilege Escalation Attempt", "high", r"(?i)chmod\s+(?:\+s|4[0-7]{3})", 1),
]

def seed_default_rules() -> int:
    with _conn() as c:
        existing = c.execute("SELECT COUNT(*) FROM custom_rules").fetchone()[0]
        if existing > 0:
            return 0
        c.executemany(
            "INSERT INTO custom_rules (rule_id, title, severity, pattern, threshold) VALUES (?, ?, ?, ?, ?)",
            DEFAULT_RULES,
        )
    return len(DEFAULT_RULES)


def toggle_rule(rule_id: str, enabled: bool) -> dict | None:
    import os
    import sqlite3
    db = globals().get("DB_PATH") or os.getenv("META_DB_PATH", "logsentinel_meta.db")
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("ALTER TABLE custom_rules ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
        except Exception:
            pass
        cur = conn.execute(
            "UPDATE custom_rules SET enabled = ? WHERE rule_id = ?",
            (1 if enabled else 0, rule_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM custom_rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["enabled"] = bool(d.get("enabled", 1))
        return d


def test_rule_pattern(pattern: str, sample_lines: list[str]) -> dict:
    import re
    if not pattern.strip():
        raise ValueError("Pattern cannot be empty")
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid regex: {exc}") from exc
    matches = [line for line in sample_lines if rx.search(line)]
    return {"matched_count": len(matches), "total_tested": len(sample_lines), "matches": matches}


_orig_list_rules = list_rules


def list_rules() -> list[dict]:
    from backend.app.services.mitre_matrix import infer_mitre_mapping
    out = []
    for r in _orig_list_rules():
        d = dict(r)
        d["enabled"] = bool(d.get("enabled", 1))
        if not d.get("mitre_id"):
            mid, mtac = infer_mitre_mapping(str(d.get("title", "")), str(d.get("pattern", "")))
            d["mitre_id"] = mid
            d["mitre_tactic"] = mtac
        else:
            d.setdefault("mitre_tactic", "")
        out.append(d)
    return out
