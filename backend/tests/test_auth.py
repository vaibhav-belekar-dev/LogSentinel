from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.auth_store import seed_default_users


def test_login_and_rbac(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "auth_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()

    client = TestClient(app)

    # Unauthenticated request to /auth/me fails
    assert client.get("/api/v1/auth/me").status_code == 401

    # Invalid login fails
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401

    # Analyst login succeeds, but cannot create rules (403)
    res_analyst = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"})
    assert res_analyst.status_code == 200
    analyst_token = res_analyst.json()["access_token"]
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_token}"}).json()["role"] == "analyst"

    r_forbidden = client.post(
        "/api/v1/webhooks/test",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_forbidden.status_code == 403

    # Admin login succeeds and can create rules
    res_admin = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
    assert res_admin.status_code == 200
    admin_token = res_admin.json()["access_token"]

    r_ok = client.post(
        "/api/v1/webhooks/test",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r_ok.status_code == 200
