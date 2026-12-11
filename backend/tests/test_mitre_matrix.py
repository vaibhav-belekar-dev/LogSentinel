from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services import rules_store
from backend.app.services.correlator import correlate_events
from backend.app.services.mitre_matrix import infer_mitre_mapping


def test_mitre_auto_mapping_and_disabled_rule(tmp_path, monkeypatch):
    db = tmp_path / "rules.db"
    monkeypatch.setattr(rules_store, "DB_PATH", str(db))
    tid, tactic = infer_mitre_mapping("Mimikatz LSASS Dump", r"mimikatz")
    assert tid == "T1003"
    assert tactic == "Credential Access"

    rule = rules_store.add_rule("Custom PowerShell Encoded", "critical", r"-enc\s+abc")
    assert rule["mitre_id"] == "T1059"
    assert rule["mitre_tactic"] == "Execution"

    events = [{"message": "powershell -enc abcdef", "raw_event": ""}]
    inc_on = correlate_events(events, custom_rules=rules_store.list_rules())
    assert len(inc_on) == 1
    assert "T1059" in inc_on[0]["mitre"][0]

    rules_store.toggle_rule(rule["rule_id"], False)
    inc_off = correlate_events(events, custom_rules=rules_store.list_rules())
    assert inc_off == []


def test_mitre_matrix_endpoint(tmp_path, monkeypatch):
    db = tmp_path / "rules2.db"
    monkeypatch.setattr(rules_store, "DB_PATH", str(db))

    async def fake_search(limit=500):
        return [{"message": "Failed password for root from 10.0.0.5", "username": "root", "hostname": "srv1", "source_ip": "10.0.0.5"},
                {"message": "Accepted password for root from 10.0.0.5", "username": "root", "hostname": "srv1", "source_ip": "10.0.0.5"}]

    monkeypatch.setattr(main, "search_events", fake_search)
    client = TestClient(main.app)
    res = client.get("/api/v1/mitre/matrix")
    assert res.status_code == 200
    data = res.json()
    assert data["total_count"] >= 10
    assert data["covered_count"] >= 4
    assert data["active_incident_hits"] >= 1
