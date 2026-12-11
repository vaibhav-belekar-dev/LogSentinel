import socket
import argparse, json, socket, time
from datetime import datetime, timezone
from pathlib import Path
import httpx
from logsentinel.parsers import parse_line

CFG_FILE = Path(".linux_agent_config.json")

def ensure_registered(server: str, host: str) -> dict:
    if CFG_FILE.exists():
        return json.loads(CFG_FILE.read_text(encoding="utf-8"))
    r = httpx.post(f"{server}/api/v1/agents/register", json={"hostname": host, "platform": "linux"}, timeout=10.0)
    r.raise_for_status()
    cfg = r.json()
    CFG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print(f"Registered agent: {cfg['agent_id']}")
    return cfg

def send_heartbeat(server_url: str, hostname: str, platform_name: str, api_key: str = "") -> bool:
    import json as _json
    import urllib.request as _req
    url = f"{server_url.rstrip('/')}/api/v1/agents/heartbeat"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = _req.Request(
        url,
        data=_json.dumps({"host": hostname, "platform": platform_name}).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with _req.urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def fetch_journald_lines(unit: str = "", count: int = 50) -> list[str]:
    import subprocess
    cmd = ["journalctl", "-n", str(count), "--no-pager", "-o", "short-iso"]
    if unit:
        cmd.extend(["-u", unit])
    try:
        out = subprocess.check_output(cmd, text=True, errors="replace")
        return [ln for ln in out.splitlines() if ln.strip()]
    except Exception:
        return []


def main() -> None:
    p = argparse.ArgumentParser(description="LogSentinel Linux Collector Agent")
    p.add_argument("path", nargs="?", default="/var/log/auth.log", help="Path to log file (e.g. /var/log/auth.log)")
    p.add_argument("--server", default="http://127.0.0.1:8080")
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--journald", action="store_true", help="Read recent events from systemd journalctl")
    p.add_argument("--unit", default="", help="Optional systemd unit filter for --journald")
    args = p.parse_args()
    host = socket.gethostname()
    cfg = ensure_registered(args.server, host)
    fp = Path(args.path)
    offset, buffer, seen_j = 0, [], set()
    while True:
        lines = []
        if args.journald:
            for ln in fetch_journald_lines(args.unit):
                if ln not in seen_j:
                    seen_j.add(ln)
                    lines.append(ln)
        elif fp.exists() and fp.stat().st_size > offset:
            with fp.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
                offset = f.tell()
        if lines:
            for ln in lines:
                ev = parse_line(ln)
                sev = {"CRITICAL": "critical", "ERROR": "high", "WARN": "medium"}.get(ev.level, "low")
                buffer.append({
                    "timestamp": (ev.timestamp.astimezone(timezone.utc) if ev.timestamp and ev.timestamp.tzinfo else datetime.now(timezone.utc)).isoformat(),
                    "agent_id": cfg["agent_id"], "hostname": host, "platform": "linux",
                    "event_category": "authentication" if ev.source == "auth" else "system",
                    "event_type": ev.source, "username": ev.user, "source_ip": ev.ip,
                    "severity": sev, "source": ev.source, "message": ev.message, "raw_event": ev.raw,
                })
        if buffer:
            try:
                r = httpx.post(f"{args.server}/api/v1/events/ingest", json={"events": buffer}, headers={"X-API-Key": cfg["api_key"]}, timeout=10.0)
                r.raise_for_status()
                print(f"Shipped {r.json().get('indexed', 0)} Linux events -> {args.server}")
                buffer.clear()
            except Exception as exc:
                print(f"Buffered {len(buffer)} events (server unreachable: {exc})")
        send_heartbeat(server_url=args.server if hasattr(args, "server") else "http://127.0.0.1:8080", hostname=socket.gethostname(), platform_name="linux", api_key=getattr(args, "api_key", "") or "")
        time.sleep(args.interval)

if __name__ == "__main__":
    main()