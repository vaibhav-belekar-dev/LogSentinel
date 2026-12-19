from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from backend.app import main
from backend.app.services.export_utils import events_to_csv, incidents_to_csv
from backend.app.services.scheduler import is_job_due


def test_is_job_due_logic():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    assert is_job_due("retention", {"retention_enabled": False}, now=now) is False
    assert is_job_due("retention", {"retention_enabled": True, "last_retention_run": ""}, now=now) is True
    recent = (now - timedelta(hours=2)).isoformat()
    old = (now - timedelta(hours=25)).isoformat()
    assert is_job_due("retention", {"retention_enabled": True, "last_retention_run": recent}, now=now) is False
    assert is_job_due("retention", {"retention_enabled": True, "last_retention_run": old}, now=now) is True
    assert is_job_due("digest", {"digest_enabled": True, "digest_interval_hours": 4, "last_digest_run": recent}, now=now) is False
    assert is_job_due("digest", {"digest_enabled": True, "digest_interval_hours": 1, "last_digest_run": recent}, now=now) is True


def test_export_csv_and_endpoints(monkeypatch):
    sample_events = [
        {"timestamp": "2026-12-19T10:00:00Z", "level": "ERROR", "service": "sshd", "message": "Failed password"}
    ]
    sample_incidents = [
        {"id": "inc-1", "title": "SSH Brute Force", "severity": "high", "mitre_technique": "T1110", "count": 5}
    ]
    assert "Failed password" in events_to_csv(sample_events)
    assert "SSH Brute Force" in incidents_to_csv(sample_incidents)

    async def fake_search(q="", platform="", severity="", source_ip="", limit=100):
        return sample_events

    monkeypatch.setattr(main, "search_events", fake_search)
    monkeypatch.setattr(main, "correlate_events", lambda evs, custom_rules=None: sample_incidents)
    monkeypatch.setattr(main, "filter_suppressed_incidents", lambda inc: (inc, 2))
    monkeypatch.setenv("ENABLE_SCHEDULER_LOOP", "false")

    client = TestClient(main.app)
    r1 = client.get("/api/v1/events/export?fmt=csv")
    assert r1.status_code == 200 and "text/csv" in r1.headers["content-type"]
    assert "Failed password" in r1.text

    r2 = client.get("/api/v1/events/export?fmt=json")
    assert r2.status_code == 200 and r2.json()["count"] == 1

    r3 = client.get("/api/v1/incidents/export?fmt=csv")
    assert r3.status_code == 200 and "SSH Brute Force" in r3.text

    r4 = client.get("/api/v1/incidents/export?fmt=json")
    assert r4.status_code == 200 and r4.json()["suppressed_count"] == 2
