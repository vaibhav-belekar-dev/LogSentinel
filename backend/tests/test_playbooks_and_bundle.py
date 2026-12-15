from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services.playbook_store import get_playbook_for_incident


def test_playbook_matching_and_bundle_endpoint(monkeypatch):
    pb = get_playbook_for_incident({"title": "Account Compromise", "mitre": ["T1110 Brute Force"]})
    assert pb["mitre_id"] == "T1110"
    assert len(pb["containment"]) >= 1

    async def fake_search(limit=500):
        return [
            {"message": "Failed password for root from 185.220.101.5", "username": "root", "hostname": "srv1", "source_ip": "185.220.101.5"},
            {"message": "Accepted password for root from 185.220.101.5", "username": "root", "hostname": "srv1", "source_ip": "185.220.101.5"},
        ]

    monkeypatch.setattr(main, "search_events", fake_search)
    client = TestClient(main.app)

    r_pb = client.get("/api/v1/playbooks?mitre_id=T1059")
    assert r_pb.status_code == 200
    assert r_pb.json()["playbook"]["mitre_id"] == "T1059"

    r_bundle = client.get("/api/v1/incidents/INC-COMP-srv1-root/bundle")
    assert r_bundle.status_code == 200
    data = r_bundle.json()
    assert data["incident"]["incident_id"] == "INC-COMP-srv1-root"
    assert data["playbook"]["mitre_id"] == "T1110"
    assert data["related_events_count"] == 2
