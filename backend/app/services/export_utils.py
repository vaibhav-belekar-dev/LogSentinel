"""CSV export helpers for filtered events and correlated incidents."""

from __future__ import annotations

import csv
import io
from typing import Any


def events_to_csv(events: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = ["timestamp", "level", "service", "source", "host", "event_id", "src_ip", "message"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for e in events:
        row = {k: ("" if e.get(k) is None else str(e.get(k))) for k in cols}
        w.writerow(row)
    return buf.getvalue()


def incidents_to_csv(incidents: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = ["id", "title", "severity", "mitre_technique", "mitre_tactic", "count", "host", "src_ip", "summary"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for inc in incidents:
        row = {k: ("" if inc.get(k) is None else str(inc.get(k))) for k in cols}
        w.writerow(row)
    return buf.getvalue()
