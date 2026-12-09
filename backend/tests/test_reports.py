from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.report_builder import build_soc_report


def test_build_soc_report_markdown():
    rep = build_soc_report(
        summary={"total": 42},
        incidents=[{"title": "SSH Brute Force", "severity": "HIGH", "mitre_id": "T1110", "status": "investigating", "note": "IP blocked"}],
        agents=[{"hostname": "web-01", "platform": "linux", "status": "online"}],
        platform="linux",
    )
    assert rep["total_events"] == 42
    assert rep["online_agents"] == 1
    assert "SSH Brute Force" in rep["markdown"]
    assert "T1110" in rep["markdown"]
    assert "investigating" in rep["markdown"]


def test_reports_summary_endpoint():
    client = TestClient(app)
    r_json = client.get("/api/v1/reports/summary?platform=all&format=json")
    assert r_json.status_code == 200
    assert "markdown" in r_json.json()

    r_md = client.get("/api/v1/reports/summary?platform=all&format=markdown")
    assert r_md.status_code == 200
    assert "# LogSentinel SIEM" in r_md.text
