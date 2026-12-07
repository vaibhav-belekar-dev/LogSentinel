from fastapi.testclient import TestClient
from backend.app.main import app

def test_create_list_delete_rule(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.app.services.rules_store.DB_PATH", str(tmp_path / "meta.db"))
    client = TestClient(app)
    r = client.post("/api/v1/rules", json={"title": "PowerShell Encoded", "severity": "critical", "pattern": "(?i)-encodedcommand", "threshold": 1})
    assert r.status_code == 200
    rid = r.json()["rule_id"]
    assert client.get("/api/v1/rules").json()["count"] == 1
    assert client.delete(f"/api/v1/rules/{rid}").json()["deleted"] is True

def test_seed_default_rules(tmp_path, monkeypatch):
    from backend.app.services.rules_store import seed_default_rules, list_rules
    monkeypatch.setattr("backend.app.services.rules_store.DB_PATH", str(tmp_path / "seed.db"))
    assert seed_default_rules() == 4
    assert len(list_rules()) == 4
    assert seed_default_rules() == 0
