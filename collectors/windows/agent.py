import argparse, json, socket, subprocess, time
from datetime import datetime, timezone
import httpx

def fetch_win_events(log_name: str, count: int) -> list[dict]:
    ps = f"Get-WinEvent -LogName '{log_name}' -MaxEvents {count} | Select-Object Id, TimeCreated, LevelDisplayName, ProviderName, Message | ConvertTo-Json -Compress"
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, errors="replace").strip()
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]

def to_normalized(ev: dict, log_name: str, host: str) -> dict:
    lvl = str(ev.get("LevelDisplayName") or "Information").lower()
    sev = "critical" if "crit" in lvl else ("high" if "err" in lvl else ("medium" if "warn" in lvl else "low"))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": f"win-{host}",
        "hostname": host,
        "platform": "windows",
        "event_category": "security" if log_name == "Security" else "system",
        "event_type": f"win_event_{ev.get('Id', 0)}",
        "severity": sev,
        "source": f"windows_{log_name.lower()}",
        "original_event_id": ev.get("Id"),
        "message": str(ev.get("Message") or "").splitlines()[0][:240],
        "raw_event": ev,
    }

def main() -> None:
    p = argparse.ArgumentParser(description="LogSentinel Windows Collector Agent")
    p.add_argument("--server", default="http://127.0.0.1:8080")
    p.add_argument("--log", default="System", help="Windows Event Log name (System, Application, Security)")
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--interval", type=int, default=0, help="Poll interval in seconds (0 = run once)")
    args = p.parse_args()
    host = socket.gethostname()
    while True:
        raw_evs = fetch_win_events(args.log, args.count)
        batch = [to_normalized(e, args.log, host) for e in raw_evs]
        r = httpx.post(f"{args.server}/api/v1/events/ingest", json={"events": batch}, timeout=10.0)
        print(f"Shipped {r.json().get('indexed', 0)} Windows {args.log} events -> {args.server}")
        if args.interval <= 0:
            break
        time.sleep(args.interval)

if __name__ == "__main__":
    main()