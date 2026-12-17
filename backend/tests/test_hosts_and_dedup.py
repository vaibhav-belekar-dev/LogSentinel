from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services.host_risk import build_host_risk_inventory
from backend.app.services.dedup import deduplicate_events


def test_host_risk_and_dedup_logic():
    events = [
        {"hostname": "srv-web", "platform": "linux", "service": "sshd", "level": "CRITICAL", "source_ip": "185.220.101.5", "message": "Failed password", "timestamp": "2026-12-17T10:00:00Z"},
        {"hostname": "srv-web", "platform": "linux", "service": "sshd", "level": "CRITICAL", "source_ip": "185.220.101.5", "message": "Failed password", "timestamp": "2026-12-17T10:01:00Z"},
        {"hostname": "srv-app", "platform": "windows", "service": "sys", "level": "INFO", "source_ip": "10.0.0.2", "message": "OK", "timestamp": "2026-12-17T10:00:00Z"},
    ]
    incidents = [{"title": "Potential Account Compromise: root@srv-web"}]
    agents = [{"hostname": "srv-web", "platform": "linux", "status": "online"}]
    threat_ips = [{"ip": "185.220.101.5"}]

    hosts = build_host_risk_inventory(events, incidents, agents, threat_ips)
    assert hosts[0]["hostname"] == "srv-web"
    assert hosts[0]["risk_level"] == "CRITICAL"
    assert hosts[0]["malicious_ip_hits"] == 2

    dedup = deduplicate_events(events)
    assert dedup["raw_count"] == 3
    assert dedup["group_count"] == 2
    assert dedup["suppressed_count"] == 1
    assert dedup["groups"][0]["count"] == 2


def test_hosts_and_dedup_endpoints(monkeypatch):
    async def fake_search(limit=500):
        return [
            {"hostname": "srv-1", "service": "auth", "level": "ERROR", "message": "Bad login", "timestamp": "2026-12-17T10:00:00Z"},
            {"hostname": "srv-1", "service": "auth", "level": "ERROR", "message": "Bad login", "timestamp": "2026-12-17T10:00:05Z"},
        ]

    monkeypatch.setattr(main, "search_events", fake_search)
    client = TestClient(main.app)
    r_hosts = client.get("/api/v1/hosts")
    assert r_hosts.status_code == 200
    assert r_hosts.json()["count"] >= 1

    r_dedup = client.get("/api/v1/events/dedup")
    assert r_dedup.status_code == 200
    assert r_dedup.json()["suppressed_count"] == 1
