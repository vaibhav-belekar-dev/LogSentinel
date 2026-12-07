from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.auth_store import seed_default_users
from backend.app.services.saved_search_store import seed_default_searches


def test_saved_searches_crud(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "search_test.db"))
    monkeypatch.setenv("REQUIRE_DASHBOARD_AUTH", "true")
    seed_default_users()
    seed_default_searches()

    client = TestClient(app)
    token = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "analyst123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    r_list = client.get("/api/v1/searches", headers=headers)
    assert r_list.status_code == 200
    assert len(r_list.json()["searches"]) >= 3

    r_create = client.post(
        "/api/v1/searches",
        json={"name": "Sudo Escalation", "query": "sudo", "platform": "linux"},
        headers=headers,
    )
    assert r_create.status_code == 200
    sid = r_create.json()["search"]["id"]

    r_del = client.delete(f"/api/v1/searches/{sid}", headers=headers)
    assert r_del.status_code == 200
