"""OpenSearch index retention policy for dated logs-* indices."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import re
from typing import Any
import httpx

from backend.app.services.opensearch_client import OPENSEARCH_URL

_DATE_RE = re.compile(r"(\d{4})[.\-](\d{2})[.\-](\d{2})$")


def parse_index_date(index_name: str) -> date | None:
    m = _DATE_RE.search(index_name.strip())
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def find_expired_indices(indices: list[str], keep_days: int, today: date | None = None) -> list[str]:
    if keep_days < 1:
        raise ValueError("keep_days must be >= 1")
    ref = today or datetime.now(timezone.utc).date()
    cutoff = ref - timedelta(days=keep_days)
    expired = []
    for name in indices:
        if not name.startswith("logs-"):
            continue
        dt = parse_index_date(name)
        if dt and dt < cutoff:
            expired.append(name)
    return sorted(expired)


async def apply_retention(keep_days: int = 30, dry_run: bool = True) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{OPENSEARCH_URL}/_cat/indices/logs-*?format=json")
        if resp.status_code >= 400:
            return {"keep_days": keep_days, "dry_run": dry_run, "expired": [], "deleted": []}
        names = [item.get("index", "") for item in resp.json() if isinstance(item, dict)]
        expired = find_expired_indices(names, keep_days)
        deleted: list[str] = []
        if not dry_run:
            for idx in expired:
                d_resp = await client.delete(f"{OPENSEARCH_URL}/{idx}")
                if d_resp.status_code < 400:
                    deleted.append(idx)
        return {"keep_days": keep_days, "dry_run": dry_run, "expired": expired, "deleted": deleted}
