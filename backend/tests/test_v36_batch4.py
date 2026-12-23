from fastapi.testclient import TestClient

from backend.app import main
from backend.app.services import tenant_store
from backend.app.services.investigation_assistant import explain_incident


def test_explain_incident_generates_guidance():
    res = explain_incident({
        "incident_id": "inc-99",
        "title": "SSH Brute Force to Root",
        "severity": "high",
        "hostname": "web-01",
        "source_ip": "203.0.113.55",
        "username": "root",
        "mitre_technique": "T1110",
        "stages": ["failed_login", "success_login", "sudo"],
        "event_count": 14,
    })
    assert res["risk_score"] >= 85
    assert "web-01" in res["summary"]
    assert "ip:203.0.113.55" in res["pivot_queries"]
    assert len(res["recommended_actions"]) >= 2
    assert len(res["false_positive_checks"]) >= 2


def test_tenant_store_isolation(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setenv("META_DB_PATH", meta)
    ta = tenant_store.create_tenant("Acme SOC")
    tb = tenant_store.create_tenant("Beta Lab")
    assert tenant_store.get_tenant_by_key(ta["api_key"])["tenant_id"] == ta["tenant_id"]
    assert tenant_store.resolve_tenant_id(x_tenant_key=tb["api_key"]) == tb["tenant_id"]
    events = tenant_store.scope_events_to_tenant([{"msg": "a"}], ta["tenant_id"])
    events += tenant_store.scope_events_to_tenant([{"msg": "b"}], tb["tenant_id"])
    assert len(tenant_store.filter_by_tenant(events, ta["tenant_id"])) == 1
    assert tenant_store.filter_by_tenant(events, tb["tenant_id"])[0]["msg"] == "b"


def test_v36_endpoints(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setenv("META_DB_PATH", meta)
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "0")
    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)
        r_exp = client.post("/api/v1/assistant/explain", json={"title": "Test Alert", "severity": "high", "source_ip": "10.0.0.5"})
        assert r_exp.status_code == 200 and r_exp.json()["risk_score"] >= 80

        r_t = client.post("/api/v1/tenants", json={"name": "Demo Team"})
        assert r_t.status_code == 200
        key = r_t.json()["api_key"]
        tid = r_t.json()["tenant_id"]

        r_cur = client.get("/api/v1/tenants/current", headers={"X-Tenant-Key": key})
        assert r_cur.status_code == 200 and r_cur.json()["tenant_id"] == tid
    finally:
        main.app.dependency_overrides.clear()
