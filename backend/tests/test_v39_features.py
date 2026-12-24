from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services.event_queue import EventQueue
from scripts.simulate_attack import run_simulation


def test_simulate_attack_dry_run():
    res = run_simulation(dry_run=True)
    assert res["dry_run"] is True
    assert res["auditd_count"] >= 3
    assert res["ingest_count"] >= 4


def test_ingest_queue_mode(monkeypatch):
    q = EventQueue(valkey_url="")
    monkeypatch.setattr(main, "get_queue", lambda: q)
    monkeypatch.setenv("USE_EVENT_QUEUE", "true")
    monkeypatch.setenv("REQUIRE_AGENT_KEY", "false")
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "0")
    client = TestClient(main.app)
    r = client.post(
        "/api/v1/events/ingest",
        json={"events": [{"timestamp": "2026-12-24T12:00:00Z", "platform": "linux", "hostname": "h1", "event_category": "auth", "event_type": "login_failure", "severity": "medium", "source": "auth.log", "message": "Failed password"}]},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["queued"] == 1 and body["backend"] == "memory"
    assert q.depth() == 1
