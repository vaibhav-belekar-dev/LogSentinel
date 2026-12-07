from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.auth_store import seed_default_users
from backend.app.services.incident_store import get_triage_map


def test_incident_triage_workflow(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "triage_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()

    client = TestClient(app)
    token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Invalid status rejected
    r_bad = client.post("/api/v1/incidents/inc-1/triage", json={"status": "ignored"}, headers=headers)
    assert r_bad.status_code == 400

    # Analyst marks incident investigating with note
    r_inv = client.post(
        "/api/v1/incidents/inc-1/triage",
        json={"status": "investigating", "note": "Checking source IP 185.220.101.5"},
        headers=headers,
    )
    assert r_inv.status_code == 200
    assert r_inv.json()["triage"]["status"] == "investigating"
    assert r_inv.json()["triage"]["updated_by"] == "analyst"

    # Analyst resolves incident
    r_res = client.post(
        "/api/v1/incidents/inc-1/triage",
        json={"status": "resolved", "note": "Blocked IP at firewall"},
        headers=headers,
    )
    assert r_res.status_code == 200
    triage_map = get_triage_map()
    assert triage_map["inc-1"]["status"] == "resolved"
    assert triage_map["inc-1"]["note"] == "Blocked IP at firewall"
