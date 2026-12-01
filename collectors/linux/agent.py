import argparse, socket, time
from datetime import datetime, timezone
from pathlib import Path
import httpx
from logsentinel.parsers import parse_line

def main() -> None:
    p = argparse.ArgumentParser(description="LogSentinel Linux Collector Agent")
    p.add_argument("path", help="Path to log file (e.g. /var/log/auth.log)")
    p.add_argument("--server", default="http://127.0.0.1:8080")
    p.add_argument("--interval", type=float, default=2.0)
    args = p.parse_args()
    host = socket.gethostname()
    fp = Path(args.path)
    offset = 0
    while True:
        if fp.exists() and fp.stat().st_size > offset:
            with fp.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
                offset = f.tell()
            if lines:
                batch = []
                for ln in lines:
                    ev = parse_line(ln)
                    sev = {"CRITICAL": "critical", "ERROR": "high", "WARN": "medium"}.get(ev.level, "low")
                    batch.append({
                        "timestamp": (ev.timestamp.astimezone(timezone.utc) if ev.timestamp and ev.timestamp.tzinfo else datetime.now(timezone.utc)).isoformat(),
                        "agent_id": f"linux-{host}", "hostname": host, "platform": "linux",
                        "event_category": "authentication" if ev.source == "auth" else "system",
                        "event_type": ev.source, "username": ev.user, "source_ip": ev.ip,
                        "severity": sev, "source": ev.source, "message": ev.message, "raw_event": ev.raw,
                    })
                r = httpx.post(f"{args.server}/api/v1/events/ingest", json={"events": batch}, timeout=10.0)
                print(f"Shipped {r.json().get('indexed', 0)} Linux events -> {args.server}")
        time.sleep(args.interval)

if __name__ == "__main__":
    main()