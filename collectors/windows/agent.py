import socket
import argparse, json, socket, subprocess, time
from datetime import datetime, timezone
from pathlib import Path
import httpx

CFG_FILE = Path(".win_agent_config.json")

def ensure_registered(server: str, host: str) -> dict:
    if CFG_FILE.exists():
        return json.loads(CFG_FILE.read_text(encoding="utf-8"))
    r = httpx.post(f"{server}/api/v1/agents/register", json={"hostname": host, "platform": "windows"}, timeout=10.0)
    r.raise_for_status()
    cfg = r.json()
    CFG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print(f"Registered agent: {cfg['agent_id']}")
    return cfg

def fetch_win_events(log_name: str, count: int, event_ids: list[int] | None = None) -> list[dict]:
    if event_ids:
        ids_str = ",".join(str(int(i)) for i in event_ids)
        ps = f"Get-WinEvent -FilterHashtable @{{LogName='{log_name}';Id=@({ids_str})}} -MaxEvents {count} | Select-Object Id, TimeCreated, LevelDisplayName, ProviderName, Message | ConvertTo-Json -Compress"
    else:
        ps = f"Get-WinEvent -LogName '{log_name}' -MaxEvents {count} | Select-Object Id, TimeCreated, LevelDisplayName, ProviderName, Message | ConvertTo-Json -Compress"
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, errors="replace").strip()
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]

def to_normalized(ev: dict, log_name: str, host: str, agent_id: str) -> dict:
    lvl = str(ev.get("LevelDisplayName") or "Information").lower()
    sev = "critical" if "crit" in lvl else ("high" if "err" in lvl else ("medium" if "warn" in lvl else "low"))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent_id, "hostname": host, "platform": "windows",
        "event_category": "security" if log_name == "Security" else "system",
        "event_type": f"win_event_{ev.get('Id', 0)}", "severity": sev,
        "source": f"windows_{log_name.lower()}", "original_event_id": ev.get("Id"),
        "message": str(ev.get("Message") or "").splitlines()[0][:240], "raw_event": ev,
    }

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


def main() -> None:
    p = argparse.ArgumentParser(description="LogSentinel Windows Collector Agent")
    p.add_argument("--server", default="http://127.0.0.1:8080")
    p.add_argument("--log", default="System")
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--interval", type=int, default=0)
    p.add_argument("--event-ids", default="", help="Comma-separated Windows Event IDs (e.g. 4625,4624,4672)")
    args = p.parse_args()
    event_ids = [int(x.strip()) for x in args.event_ids.split(",") if x.strip().isdigit()] if args.event_ids else None
    host = socket.gethostname()
    cfg = ensure_registered(args.server, host)
    buffer: list[dict] = []
    seen_keys: set[str] = set()
    while True:
        for e in fetch_win_events(args.log, args.count, event_ids):
            k = f"{e.get('Id')}:{e.get('TimeCreated')}"
            if k not in seen_keys:
                seen_keys.add(k)
                buffer.append(to_normalized(e, args.log, host, cfg["agent_id"]))
        try:
            r = httpx.post(f"{args.server}/api/v1/events/ingest", json={"events": buffer}, headers={"X-API-Key": cfg["api_key"]}, timeout=10.0)
            r.raise_for_status()
            print(f"Shipped {r.json().get('indexed', 0)} Windows {args.log} events -> {args.server}")
            buffer.clear()
        except Exception as exc:
            print(f"Buffered {len(buffer)} events (server unreachable: {exc})")
        if args.interval <= 0:
            break
        send_heartbeat(server_url=args.server if hasattr(args, "server") else "http://127.0.0.1:8080", hostname=socket.gethostname(), platform_name="windows", api_key=getattr(args, "api_key", "") or "")
        time.sleep(args.interval)

if __name__ == "__main__":
    main()