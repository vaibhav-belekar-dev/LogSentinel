from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services import rules_store
from backend.app.services.sigma_importer import parse_sigma_rule

SAMPLE_SIGMA = """
title: Encoded PowerShell Download
level: critical
tags:
  - attack.execution
  - attack.t1059.001
detection:
  selection:
    CommandLine|contains:
      - -enc
      - DownloadString
  condition: selection
"""


def test_parse_and_import_export_sigma(tmp_path, monkeypatch):
    monkeypatch.setattr(rules_store, "DB_PATH", str(tmp_path / "rules.db"))

    parsed = parse_sigma_rule(SAMPLE_SIGMA)
    assert parsed["title"] == "Encoded PowerShell Download"
    assert parsed["severity"] == "critical"
    assert parsed["mitre_id"] == "T1059"
    assert parsed["mitre_tactic"] == "Execution"

    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)
        res = client.post("/api/v1/rules/import-sigma", json={"content": SAMPLE_SIGMA})
        assert res.status_code == 200
        assert res.json()["imported"] == 1

        exp = client.get("/api/v1/rules/export?fmt=yaml")
        assert exp.status_code == 200
        assert "Encoded PowerShell Download" in exp.text
        assert "attack.t1059" in exp.text
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
