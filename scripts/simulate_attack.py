"""Safe multi-stage attack simulation script for live LogSentinel demos and testing."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import urllib.request


def build_demo_events() -> dict:
    now = datetime.now(timezone.utc).isoformat()
    auditd_lines = [
        'type=USER_AUTH msg=audit(1735000001.100:10): pid=201 uid=0 auid=4294967295 msg=\'op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=prod-web-01 addr=198.51.100.42 terminal=ssh res=failed\'',
        'type=USER_AUTH msg=audit(1735000002.200:11): pid=201 uid=0 auid=4294967295 msg=\'op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=prod-web-01 addr=198.51.100.42 terminal=ssh res=failed\'',
        'type=USER_AUTH msg=audit(1735000003.300:12): pid=201 uid=0 auid=4294967295 msg=\'op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=prod-web-01 addr=198.51.100.42 terminal=ssh res=success\'',
    ]
    ingest_batch = {
        "events": [
            {
                "timestamp": now,
                "platform": "linux",
                "hostname": "prod-web-01",
                "event_category": "authentication",
                "event_type": "login_failure",
                "username": "root",
                "source_ip": "198.51.100.42",
                "severity": "medium",
                "source": "auth.log",
                "message": "Failed password for root from 198.51.100.42 port 51234 ssh2",
            },
            {
                "timestamp": now,
                "platform": "linux",
                "hostname": "prod-web-01",
                "event_category": "authentication",
                "event_type": "login_success",
                "username": "root",
                "source_ip": "198.51.100.42",
                "severity": "low",
                "source": "auth.log",
                "message": "Accepted password for root from 198.51.100.42 port 51234 ssh2",
            },
            {
                "timestamp": now,
                "platform": "linux",
                "hostname": "prod-web-01",
                "event_category": "privilege",
                "event_type": "sudo_command",
                "username": "root",
                "source_ip": "198.51.100.42",
                "severity": "high",
                "source": "auth.log",
                "message": "sudo: root : TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow",
            },
            {
                "timestamp": now,
                "platform": "windows",
                "hostname": "WIN-DC01",
                "event_category": "authentication",
                "event_type": "login_failure",
                "username": "Administrator",
                "source_ip": "198.51.100.42",
                "severity": "medium",
                "source": "windows_security",
                "original_event_id": 4625,
                "message": "An account failed to log on. Account Name: Administrator Source Network Address: 198.51.100.42",
            },
        ]
    }
    return {"auditd_lines": auditd_lines, "ingest_batch": ingest_batch}


def _post(url: str, payload: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_simulation(base_url: str = "http://127.0.0.1:8088", dry_run: bool = False) -> dict:
    data = build_demo_events()
    if dry_run:
        return {"dry_run": True, "auditd_count": len(data["auditd_lines"]), "ingest_count": len(data["ingest_batch"]["events"])}
    base = base_url.rstrip("/")
    r_aud = _post(f"{base}/api/v1/logs/auditd", {"hostname": "prod-web-01", "lines": data["auditd_lines"]})
    r_ing = _post(f"{base}/api/v1/events/ingest", data["ingest_batch"])
    return {"auditd": r_aud, "ingest": r_ing}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Send safe multi-stage demo attack logs to LogSentinel.")
    ap.add_argument("--url", default="http://127.0.0.1:8088", help="LogSentinel base URL")
    ap.add_argument("--dry-run", action="store_true", help="Print payload counts without sending")
    args = ap.parse_args()
    print(json.dumps(run_simulation(args.url, dry_run=args.dry_run), indent=2))
