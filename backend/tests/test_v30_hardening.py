from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services import suppression_store, webhook_store


def test_digest_dispatch_args_and_incident_suppression(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setenv("META_DB_PATH", meta)
    monkeypatch.setattr(webhook_store, "DB_PATH", meta)

    webhook_store.add_webhook("SOC Hook", "https://example.com/hook", "low")
    captured = []

    async def fake_dispatch(url, title, severity, details=""):
        captured.append((url, title, severity, details))
        return 200

    async def fake_search(limit=500):
        return [
            {"hostname": "dev-box", "username": "root", "source_ip": "10.0.0.9", "message": "Failed password for root"},
            {"hostname": "dev-box", "username": "root", "source_ip": "10.0.0.9", "message": "Accepted password for root"},
        ]

    monkeypatch.setattr(main, "dispatch_alert", fake_dispatch)
    monkeypatch.setattr(main, "search_events", fake_search)
    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)
        r_dig = client.post("/api/v1/reports/digest")
        assert r_dig.status_code == 200
        assert r_dig.json()["sent"] == 1
        assert isinstance(captured[0][1], str) and captured[0][2] == "info"

        suppression_store.add_suppression("host", "dev-box", "Maintenance")
        r_inc = client.get("/api/v1/incidents")
        assert r_inc.status_code == 200
        assert r_inc.json()["count"] == 0
        assert r_inc.json()["suppressed_count"] == 1
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
