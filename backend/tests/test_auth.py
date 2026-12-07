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


def test_user_management_and_password_change(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "users_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()

    client = TestClient(app)
    admin_token = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"}).json()["access_token"]
    analyst_token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}).json()["access_token"]

    # Analyst cannot access /api/v1/users
    assert client.get("/api/v1/users", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403

    # Admin creates new analyst user
    r_create = client.post(
        "/api/v1/users",
        json={"username": "soc_tier1", "password": "secret123", "role": "analyst"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r_create.status_code == 200
    assert r_create.json()["user"]["username"] == "soc_tier1"

    # Duplicate fails
    r_dup = client.post(
        "/api/v1/users",
        json={"username": "soc_tier1", "password": "secret123", "role": "analyst"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r_dup.status_code == 400

    # New user logs in and changes password
    soc_token = client.post("/api/v1/auth/login", json={"username": "soc_tier1", "password": "secret123"}).json()["access_token"]
    r_pw = client.post(
        "/api/v1/auth/password",
        json={"current_password": "secret123", "new_password": "newpass456"},
        headers={"Authorization": f"Bearer {soc_token}"},
    )
    assert r_pw.status_code == 200

    assert client.post("/api/v1/auth/login", json={"username": "soc_tier1", "password": "secret123"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "soc_tier1", "password": "newpass456"}).status_code == 200

    # Admin deletes user, cannot delete self
    assert client.delete("/api/v1/users/soc_tier1", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200
    assert client.delete("/api/v1/users/admin", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 400
