from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.auth_store import seed_default_users
from backend.app.services.threat_intel import classify_ip, enrich_event_ips, seed_default_threat_ips


def test_ip_classification_and_enrichment(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "intel_test.db"))
    seed_default_threat_ips()

    assert classify_ip("10.0.0.5")["scope"] == "private"
    assert classify_ip("8.8.8.8")["scope"] == "public"
    hit = classify_ip("185.220.101.5")
    assert hit["is_malicious"] is True

    ev = enrich_event_ips({"message": "Failed password from 185.220.101.5 port 22"})
    assert ev["source_ip"] == "185.220.101.5"
    assert ev["ip_scope"] == "public"
    assert "threat_intel" in ev


def test_threat_intel_endpoints_rbac(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "intel_api_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()
    seed_default_threat_ips()

    client = TestClient(app)
    admin_token = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"}).json()["access_token"]
    analyst_token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}).json()["access_token"]

    r_lookup = client.get("/api/v1/intel/lookup?ip=185.220.101.5", headers={"Authorization": f"Bearer {analyst_token}"})
    assert r_lookup.status_code == 200
    assert r_lookup.json()["is_malicious"] is True

    # Analyst cannot add IPs
    assert client.post(
        "/api/v1/intel/ips",
        json={"ip": "203.0.113.77", "label": "Test Attacker"},
        headers={"Authorization": f"Bearer {analyst_token}"},
    ).status_code == 403

    # Admin adds and deletes IP
    assert client.post(
        "/api/v1/intel/ips",
        json={"ip": "203.0.113.77", "label": "Test Attacker", "severity": "CRITICAL"},
        headers={"Authorization": f"Bearer {admin_token}"},
    ).status_code == 200
    assert client.delete(
        "/api/v1/intel/ips/203.0.113.77",
        headers={"Authorization": f"Bearer {admin_token}"},
    ).status_code == 200
