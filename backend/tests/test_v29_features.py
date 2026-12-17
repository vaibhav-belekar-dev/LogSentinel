from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services import suppression_store, webhook_store
from backend.app.services.suppression_store import filter_suppressed_incidents


def test_suppressions_html_report_metrics_and_deliveries(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setenv("META_DB_PATH", meta)
    monkeypatch.setattr(webhook_store, "DB_PATH", meta)

    webhook_store.record_delivery("https://example.com/hook", "Test Alert", "high", 200, True)

    async def fake_search(limit=500):
        return [{"hostname": "srv-1", "platform": "linux", "level": "ERROR", "message": "Failed password", "timestamp": "2026-12-17T10:00:00Z"}]

    monkeypatch.setattr(main, "search_events", fake_search)
    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    main.app.dependency_overrides[main.get_current_user] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)

        r_add = client.post("/api/v1/suppressions", json={"scope": "host", "value": "dev-box", "reason": "Maintenance"})
        assert r_add.status_code == 200
        sid = r_add.json()["suppression_id"]

        kept, suppressed = filter_suppressed_incidents(
            [{"incident_id": "1", "title": "Alert on dev-box", "stages": []}, {"incident_id": "2", "title": "Alert on prod-1", "stages": []}],
            suppression_store.list_suppressions(),
        )
        assert len(kept) == 1 and suppressed == 1

        r_html = client.get("/api/v1/reports/html")
        assert r_html.status_code == 200
        assert "LogSentinel SIEM - SOC Shift Report" in r_html.text

        r_met = client.get("/api/v1/admin/metrics")
        assert r_met.status_code == 200
        assert "uptime_sec" in r_met.json() and r_met.json()["suppressions_count"] == 1

        r_dlv = client.get("/api/v1/webhooks/deliveries")
        assert r_dlv.status_code == 200
        assert r_dlv.json()["count"] == 1 and r_dlv.json()["deliveries"][0]["ok"] is True

        r_del = client.delete(f"/api/v1/suppressions/{sid}")
        assert r_del.status_code == 200 and r_del.json()["deleted"] is True
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
        main.app.dependency_overrides.pop(main.get_current_user, None)
