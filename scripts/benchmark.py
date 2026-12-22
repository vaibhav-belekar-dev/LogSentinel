"""Lightweight throughput and latency benchmark for LogSentinel core components."""

from __future__ import annotations

import json
import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from typing import Any

from backend.app.services.auditd_parser import parse_auditd_line
from backend.app.services.event_queue import EventQueue
from backend.app.services.rate_limiter import SlidingWindowRateLimiter


SAMPLE_AUDITD = (
    'type=USER_AUTH msg=audit(1734880000.123:42): pid=101 uid=0 auid=4294967295 '
    'msg=\'op=PAM:authentication grantors=? acct="root" exe="/usr/sbin/sshd" '
    'hostname=web-01 addr=203.0.113.10 terminal=ssh res=failed\''
)


def run_benchmark(n: int = 5000) -> dict[str, Any]:
    # 1. Queue throughput
    q = EventQueue(valkey_url="")
    batch = [{"msg": f"evt-{i}", "severity": "info"} for i in range(n)]
    t0 = time.perf_counter()
    q.enqueue(batch)
    items = q.dequeue(count=n)
    q.ack([mid for mid, _ in items])
    t_q = max(time.perf_counter() - t0, 1e-6)

    # 2. Auditd parser throughput
    t1 = time.perf_counter()
    for _ in range(n):
        parse_auditd_line(SAMPLE_AUDITD)
    t_p = max(time.perf_counter() - t1, 1e-6)

    # 3. Rate limiter throughput
    rl = SlidingWindowRateLimiter(limit_per_minute=n + 10)
    t2 = time.perf_counter()
    for i in range(n):
        rl.check(f"10.0.0.{i % 20}")
    t_r = max(time.perf_counter() - t2, 1e-6)

    return {
        "events": n,
        "queue_eps": round(n / t_q, 1),
        "queue_ms": round(t_q * 1000, 2),
        "auditd_eps": round(n / t_p, 1),
        "auditd_ms": round(t_p * 1000, 2),
        "ratelimit_checks_per_sec": round(n / t_r, 1),
        "ratelimit_ms": round(t_r * 1000, 2),
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
