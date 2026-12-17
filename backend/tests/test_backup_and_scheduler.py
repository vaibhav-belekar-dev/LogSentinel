from fastapi.testclient import TestClient
from backend.app import main
from backend.app.services import rules_store


def test_backup_export_restore_and_scheduler(tmp_path, monkeypatch):
    meta = str(tmp_path / "meta.db")
    monkeypatch.setenv("META_DB_PATH", meta)
    monkeypatch.setattr(rules_store, "DB_PATH", str(tmp_path / "rules.db"))

    main.app.dependency_overrides[main.require_admin] = lambda: {"username": "admin", "role": "admin"}
    try:
        client = TestClient(main.app)

        r_exp = client.get("/api/v1/admin/backup")
        assert r_exp.status_code == 200
        bundle = r_exp.json()
        assert "rules" in bundle and "threat_ips" in bundle

        bundle["rules"].append({"title": "Backup Test Rule", "severity": "high", "pattern": "backup_hit"})
        r_res = client.post("/api/v1/admin/backup/restore", json=bundle)
        assert r_res.status_code == 200
        assert r_res.json()["restored"]["rules"] == 1

        r_cfg = client.put(
            "/api/v1/admin/scheduler",
            json={"retention_enabled": True, "keep_days": 14, "digest_enabled": True, "digest_interval_hours": 12},
        )
        assert r_cfg.status_code == 200
        cfg = r_cfg.json()["config"]
        assert cfg["retention_enabled"] is True
        assert cfg["keep_days"] == 14
        assert cfg["digest_interval_hours"] == 12
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
