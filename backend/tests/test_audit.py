from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.auth_store import seed_default_users


def test_audit_log_trail(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "audit_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()

    client = TestClient(app)
    admin_token = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"}).json()["access_token"]
    analyst_token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}).json()["access_token"]

    # Analyst cannot read audit logs
    assert client.get("/api/v1/audit", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403

    # Analyst triages an incident
    client.post(
        "/api/v1/incidents/inc-99/triage",
        json={"status": "investigating", "note": "Reviewing"},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )

    # Admin reads audit logs
    r = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {admin_token}"})
    assert r.status_code == 200
    actions = [x["action"] for x in r.json()["logs"]]
    assert "login" in actions
    assert "incident_triaged" in actions
