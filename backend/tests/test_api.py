from pathlib import Path
from fastapi.testclient import TestClient
from backend.app.main import app

client = TestClient(app)

def test_health():
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["opensearch"] in {"green", "yellow"}

def test_upload_search_and_analytics():
    demo = Path("samples/demo.log").read_bytes()
    up = client.post("/api/v1/logs/upload", files={"file": ("demo.log", demo, "text/plain")}, data={"platform": "linux", "hostname": "prod-srv"})
    assert up.status_code == 200
    body = up.json()
    assert body["indexed"] == 10
    assert len(body["findings"]) >= 3

    ev = client.get("/api/v1/events", params={"q": "Redis"})
    assert ev.status_code == 200
    assert ev.json()["count"] >= 1

    summary = client.get("/api/v1/analytics/summary")
    assert summary.status_code == 200
    assert summary.json()["total_events"] >= 10
def test_timeline_endpoint():
    r = client.get("/api/v1/analytics/timeline")
    assert r.status_code == 200
    assert "buckets" in r.json()
