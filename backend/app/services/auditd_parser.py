"""Zero-dependency Linux auditd log line parser."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any


_KV_RE = re.compile(r'([a-zA-Z0-9_]+)=("[^"]*"|\S+)')
_TS_RE = re.compile(r'audit\((\d+(?:\.\d+)?):\d+\)')


def parse_auditd_line(line: str, hostname: str = "linux-host") -> dict[str, Any] | None:
    s = (line or "").strip()
    if not s or "type=" not in s:
        return None
    fields: dict[str, str] = {}
    for k, v in _KV_RE.findall(s):
        fields[k] = v.strip('"\x27')

    ev_type = fields.get("type", "UNKNOWN").upper()
    ts_m = _TS_RE.search(s)
    if ts_m:
        ts = datetime.fromtimestamp(float(ts_m.group(1)), tz=timezone.utc).isoformat()
    else:
        ts = datetime.now(timezone.utc).isoformat()

    res = fields.get("res", "").lower()
    if ev_type in ("USER_AUTH", "USER_LOGIN", "USER_ACCT") and res == "failed":
        severity = "high"
        event_category = "authentication"
    elif ev_type in ("EXECVE", "SYSCALL", "PATH"):
        severity = "info"
        event_category = "process"
    elif res == "failed":
        severity = "medium"
        event_category = "audit"
    else:
        severity = "info"
        event_category = "audit"

    user = fields.get("acct") or fields.get("auid") or fields.get("uid") or ""
    src_ip = fields.get("addr") or ""
    if src_ip in ("?", "(none)"):
        src_ip = ""

    return {
        "timestamp": ts,
        "platform": "linux",
        "source": "auditd",
        "hostname": fields.get("hostname") or hostname,
        "event_category": event_category,
        "event_type": ev_type.lower(),
        "username": user,
        "source_ip": src_ip,
        "severity": severity,
        "message": f"auditd {ev_type} res={res or 'n/a'} exe={fields.get('exe', '')}".strip(),
        "raw_event": s,
    }
