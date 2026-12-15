from datetime import date
from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services.retention import find_expired_indices


def test_find_expired_indices():
    indices = ["logs-linux-2026.10.01", "logs-windows-2026.12.14", ".opensearch-observability"]
    expired = find_expired_indices(indices, keep_days=30, today=date(2026, 12, 15))
    assert expired == ["logs-linux-2026.10.01"]


def test_retention_and_digest_endpoints(monkeypatch):
    async def fake_apply(keep_days=30, dry_run=True):
        return {"keep_days": keep_days, "dry_run": dry_run, "expired": ["logs-linux-2026.10.01"], "deleted": [] if dry_run else ["logs-linux-2026.10.01"]}

    async def fake_search(limit=500):
        return []

    monkeypatch.setattr(main, "apply_retention", fake_apply)
    monkeypatch.setattr(main, "search_events", fake_search)
    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)
        r1 = client.post("/api/v1/retention/run", json={"keep_days": 30, "dry_run": True})
        assert r1.status_code == 200
        assert r1.json()["expired"] == ["logs-linux-2026.10.01"]

        r2 = client.post("/api/v1/reports/digest")
        assert r2.status_code == 200
        assert "summary" in r2.json()
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
