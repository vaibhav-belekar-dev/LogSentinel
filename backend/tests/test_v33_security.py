from pathlib import Path
from fastapi.testclient import TestClient

from backend.app import main
from backend.app.services import agent_store
from backend.app.services.rate_limiter import SlidingWindowRateLimiter


def test_rate_limiter_sliding_window():
    rl = SlidingWindowRateLimiter(limit_per_minute=2)
    assert rl.check("1.2.3.4", now=10.0) == (True, 1)
    assert rl.check("1.2.3.4", now=20.0) == (True, 0)
    assert rl.check("1.2.3.4", now=30.0) == (False, 0)
    assert rl.check("1.2.3.4", now=71.0) == (True, 0)


def test_agent_key_rotate_and_revoke(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setattr(agent_store, "DB_PATH", meta)
    monkeypatch.setenv("META_DB_PATH", meta)
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "0")

    agt = agent_store.register_agent("win-lab-01", "windows")
    old_key = agt["api_key"]
    assert agent_store.verify_api_key(old_key) is not None

    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)
        r_rot = client.post(f"/api/v1/agents/{agt['agent_id']}/rotate-key")
        assert r_rot.status_code == 200
        new_key = r_rot.json()["api_key"]
        assert new_key != old_key
        assert agent_store.verify_api_key(old_key) is None
        assert agent_store.verify_api_key(new_key) is not None

        r_rev = client.post(f"/api/v1/agents/{agt['agent_id']}/revoke")
        assert r_rev.status_code == 200 and r_rev.json()["revoked"] is True
        assert agent_store.verify_api_key(new_key) is None
    finally:
        main.app.dependency_overrides.clear()


def test_caddyfile_and_deployment_doc_exist():
    assert "reverse_proxy backend:8080" in Path("deploy/Caddyfile").read_text(encoding="utf-8")
    assert "RATE_LIMIT_PER_MIN" in Path("docs/DEPLOYMENT.md").read_text(encoding="utf-8")
