from fastapi.testclient import TestClient
from backend.app.main import app

def test_webhook_crud(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.app.services.webhook_store.DB_PATH", str(tmp_path / "meta.db"))
    client = TestClient(app)
    r = client.post("/api/v1/webhooks", json={"name": "SOC Discord", "url": "https://example.com/hook", "min_severity": "critical"})
    assert r.status_code == 200
    wid = r.json()["webhook_id"]
    assert client.get("/api/v1/webhooks").json()["count"] == 1
    assert client.delete(f"/api/v1/webhooks/{wid}").json()["deleted"] is True

import asyncio
from backend.app.services.webhook_store import _NOTIFIED_IDS, add_webhook, notify_incidents

def test_notify_incidents_deduplicates(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.app.services.webhook_store.DB_PATH", str(tmp_path / "wh.db"))
    _NOTIFIED_IDS.clear()
    add_webhook("SOC", "https://example.com/hook", "high")
    calls = []
    async def fake_send(url, title, sev, details):
        calls.append((url, title, sev))
        return 200
    inc = [{"incident_id": "INC-TEST-1", "title": "Mimikatz Detected", "severity": "critical", "stages": ["Rule"]}]
    assert asyncio.run(notify_incidents(inc, sender=fake_send)) == 1
    assert asyncio.run(notify_incidents(inc, sender=fake_send)) == 0
    assert len(calls) == 1
