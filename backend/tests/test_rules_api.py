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


def test_rule_tester_and_toggle():
    from fastapi.testclient import TestClient
    from backend.app.main import app
    from backend.app.services.rules_store import list_rules

    client = TestClient(app)

    r_bad = client.post("/api/v1/rules/test", json={"pattern": "[invalid", "sample_lines": ["test"]})
    assert r_bad.status_code == 400

    r_ok = client.post(
        "/api/v1/rules/test",
        json={
            "pattern": r"Failed password.*root",
            "sample_lines": [
                "sshd[1]: Failed password for invalid user root from 1.2.3.4",
                "systemd[1]: Started Daily apt download",
            ],
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["matched_count"] == 1

    rules = list_rules()
    assert len(rules) >= 1
    rid = rules[0].get("rule_id") or rules[0].get("id")

    r_off = client.patch(f"/api/v1/rules/{rid}/toggle", json={"enabled": False})
    assert r_off.status_code == 200
    assert r_off.json()["rule"]["enabled"] is False

    r_on = client.patch(f"/api/v1/rules/{rid}/toggle", json={"enabled": True})
    assert r_on.status_code == 200
    assert r_on.json()["rule"]["enabled"] is True
