from fastapi.testclient import TestClient
from backend.app.main import app

def test_register_and_list_agents(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.app.services.agent_store.DB_PATH", str(tmp_path / "meta.db"))
    client = TestClient(app)
    r = client.post("/api/v1/agents/register", json={"hostname": "kali-lab", "platform": "linux"})
    assert r.status_code == 200
    data = r.json()
    assert data["agent_id"].startswith("linux-")
    assert len(data["api_key"]) == 32

    listed = client.get("/api/v1/agents")
    assert listed.status_code == 200
    assert listed.json()["count"] == 1