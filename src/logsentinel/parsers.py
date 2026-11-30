from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from logsentinel.models import LogEvent

_NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+\S+'
)

_AUTH_TS_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<proc>[^:]+):\s*(?P<msg>.*)$'
)
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_AUTH_USER_RE = re.compile(r'(?:for (?:invalid user )?|user=)(?P<user>[A-Za-z0-9_.-]+)')


def _normalize_level(raw_level: str | None, msg: str = "") -> str:
    if raw_level:
        lvl = raw_level.strip().upper()
        if lvl in {"CRITICAL", "FATAL", "CRIT"}:
            return "CRITICAL"
        if lvl in {"ERROR", "ERR"}:
            return "ERROR"
        if lvl in {"WARN", "WARNING"}:
            return "WARN"
        if lvl in {"INFO", "DEBUG"}:
            return lvl
    upper = msg.upper()
    if "CRITICAL" in upper or "FATAL" in upper:
        return "CRITICAL"
    if "ERROR" in upper or "EXCEPTION" in upper or "TRACEBACK" in upper:
        return "ERROR"
    if "WARN" in upper or "FAILED" in upper or "INVALID USER" in upper:
        return "WARN"
    return "INFO"


def parse_json_line(line: str) -> LogEvent | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    msg = str(data.get("message") or data.get("msg") or data.get("event") or stripped)
    raw_ts = data.get("timestamp") or data.get("ts") or data.get("time")
    ts: datetime | None = None
    if isinstance(raw_ts, str):
        try:
            ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        except ValueError:
            ts = None

    status = data.get("status_code") or data.get("status")
    status_code = int(status) if isinstance(status, (int, str)) and str(status).isdigit() else None

    return LogEvent(
        source="json",
        level=_normalize_level(data.get("level") or data.get("severity"), msg),
        message=msg,
        timestamp=ts,
        ip=data.get("ip") or data.get("client_ip") or data.get("remote_addr"),
        user=data.get("user") or data.get("username"),
        status_code=status_code,
        path=data.get("path") or data.get("url"),
        raw=line.rstrip("\r\n"),
    )


def parse_nginx_line(line: str) -> LogEvent | None:
    match = _NGINX_RE.match(line.strip())
    if not match:
        return None

    status_code = int(match.group("status"))
    if status_code >= 500:
        level = "ERROR"
    elif status_code >= 400:
        level = "WARN"
    else:
        level = "INFO"

    ts: datetime | None = None
    try:
        ts = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        ts = None

    user = match.group("user")
    return LogEvent(
        source="nginx",
        level=level,
        message=f'{match.group("method")} {match.group("path")} -> {status_code}',
        timestamp=ts,
        ip=match.group("ip"),
        user=None if user == "-" else user,
        status_code=status_code,
        path=match.group("path"),
        raw=line.rstrip("\r\n"),
    )


def parse_auth_line(line: str) -> LogEvent | None:
    match = _AUTH_TS_RE.match(line.strip())
    if not match:
        return None

    msg = match.group("msg")
    ts: datetime | None = None
    try:
        year = datetime.now(timezone.utc).year
        ts = datetime.strptime(f"{year} {match.group('ts')}", "%Y %b %d %H:%M:%S")
    except ValueError:
        ts = None

    ip_match = _IP_RE.search(msg)
    user_match = _AUTH_USER_RE.search(msg)

    return LogEvent(
        source="auth",
        level=_normalize_level(None, msg),
        message=f"{match.group('proc')}: {msg}",
        timestamp=ts,
        ip=ip_match.group(0) if ip_match else None,
        user=user_match.group("user") if user_match else None,
        raw=line.rstrip("\r\n"),
    )


def parse_line(line: str, fmt: str = "auto") -> LogEvent:
    if fmt == "json":
        event = parse_json_line(line)
    elif fmt == "nginx":
        event = parse_nginx_line(line)
    elif fmt == "auth":
        event = parse_auth_line(line)
    else:
        event = parse_json_line(line) or parse_nginx_line(line) or parse_auth_line(line)

    if event is not None:
        return event

    stripped = line.rstrip("\r\n")
    ip_match = _IP_RE.search(stripped)
    return LogEvent(
        source="generic",
        level=_normalize_level(None, stripped),
        message=stripped,
        ip=ip_match.group(0) if ip_match else None,
        raw=stripped,
    )