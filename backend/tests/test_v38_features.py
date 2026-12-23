from pathlib import Path
from fastapi.testclient import TestClient
from backend.app import main
from scripts.benchmark import SAMPLE_AUDITD


def test_auditd_ingest_endpoint(monkeypatch):
    indexed = []

    async def fake_bulk(events):
        indexed.extend(events)
        return len(events)

    monkeypatch.setattr(main, "bulk_index_events", fake_bulk)
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "0")
    client = TestClient(main.app)
    r = client.post("/api/v1/logs/auditd", json={"raw": SAMPLE_AUDITD, "hostname": "sec-node"})
    assert r.status_code == 200
    body = r.json()
    assert body["parsed"] == 1 and body["indexed"] == 1
    assert indexed[0].source == "auditd"
    assert indexed[0].severity == "high"


def test_interview_guide_exists():
    txt = Path("docs/INTERVIEW_GUIDE.md").read_text(encoding="utf-8")
    assert "Elevator Pitch" in txt and "1,126,633.6" in txt
