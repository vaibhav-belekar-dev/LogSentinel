import os
from datetime import datetime, timezone
import httpx
from backend.app.models.event import NormalizedEvent

OPENSEARCH_URL = os.getenv("OPENSEARCH_URL", "http://localhost:9200")

def index_for_platform(platform: str) -> str:
    day = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    p = platform.lower()
    return f"logs-{p if p in {'windows', 'linux'} else 'system'}-{day}"

async def bulk_index_events(events: list[NormalizedEvent]) -> int:
    if not events:
        return 0
    lines = []
    async with httpx.AsyncClient(timeout=10.0) as client:
        for ev in events:
            idx = index_for_platform(ev.platform)
            lines.append(f'{{"index": {{"_index": "{idx}", "_id": "{ev.event_id}"}}}}')
            lines.append(ev.model_dump_json())
        resp = await client.post(f"{OPENSEARCH_URL}/_bulk?refresh=wait_for", content="\n".join(lines) + "\n", headers={"Content-Type": "application/x-ndjson"})
        resp.raise_for_status()
    return len(events)

async def search_events(q: str = "", platform: str = "", severity: str = "", source_ip: str = "", limit: int = 100) -> list[dict]:
    must = []
    if q: must.append({"multi_match": {"query": q, "fields": ["message", "event_type", "source", "hostname"]}})
    if platform: must.append({"term": {"platform.keyword": platform.lower()}})
    if severity: must.append({"term": {"severity.keyword": severity.lower()}})
    if source_ip: must.append({"term": {"source_ip.keyword": source_ip}})
    body = {"query": {"bool": {"must": must}} if must else {"match_all": {}}, "sort": [{"ingested_at": {"order": "desc"}}], "size": limit}
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{OPENSEARCH_URL}/logs-*/_search", json=body)
        if resp.status_code == 404: return []
        resp.raise_for_status()
        return [h["_source"] for h in resp.json().get("hits", {}).get("hits", [])]

async def analytics_summary() -> dict:
    body = {"size": 0, "aggs": {"by_severity": {"terms": {"field": "severity.keyword"}}, "by_platform": {"terms": {"field": "platform.keyword"}}, "top_ips": {"terms": {"field": "source_ip.keyword", "size": 5}}}}
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{OPENSEARCH_URL}/logs-*/_search", json=body)
        if resp.status_code == 404: return {"total_events": 0, "by_severity": {}, "by_platform": {}, "top_ips": []}
        resp.raise_for_status()
        data = resp.json()
    aggs = data.get("aggregations", {})
    return {
        "total_events": data.get("hits", {}).get("total", {}).get("value", 0),
        "by_severity": {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])},
        "by_platform": {b["key"]: b["doc_count"] for b in aggs.get("by_platform", {}).get("buckets", [])},
        "top_ips": [{"ip": b["key"], "count": b["doc_count"]} for b in aggs.get("top_ips", {}).get("buckets", [])],
    }
async def timeline_histogram(interval: str = "1h") -> list[dict]:
    body = {"size": 0, "aggs": {"over_time": {"date_histogram": {"field": "timestamp", "fixed_interval": interval, "min_doc_count": 1}}}}
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{OPENSEARCH_URL}/logs-*/_search", json=body)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        buckets = resp.json().get("aggregations", {}).get("over_time", {}).get("buckets", [])
    return [{"time": b["key_as_string"], "count": b["doc_count"]} for b in buckets[-24:]]