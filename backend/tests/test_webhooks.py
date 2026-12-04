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