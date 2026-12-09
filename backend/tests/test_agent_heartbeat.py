from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.agent_store import enrich_agent_status


def test_enrich_agent_status_online_and_offline():
    now = datetime.now(timezone.utc).isoformat()
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    assert enrich_agent_status({"host": "win-1", "last_seen": now})["status"] == "online"
    assert enrich_agent_status({"host": "lin-1", "last_seen": old})["status"] == "offline"


def test_agent_heartbeat_endpoint():
    client = TestClient(app)

    r_bad = client.post("/api/v1/agents/heartbeat", json={})
    assert r_bad.status_code == 400

    client.post("/api/v1/agents/register", json={"hostname": "web-node-01", "platform": "linux"})

    r_ok = client.post("/api/v1/agents/heartbeat", json={"host": "web-node-01", "platform": "linux"})
    assert r_ok.status_code == 200
    assert r_ok.json()["agent"]["status"] == "online"

    r_list = client.get("/api/v1/agents")
    assert r_list.status_code == 200
    assert any(a["status"] == "online" for a in r_list.json()["agents"])
