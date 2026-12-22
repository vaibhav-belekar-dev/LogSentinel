from backend.app.services import auditd_parser, db_adapter
from scripts.benchmark import SAMPLE_AUDITD, run_benchmark


def test_db_adapter_sqlite_fallback(tmp_path, monkeypatch):
    db_file = str(tmp_path / "test.db")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert db_adapter.db_backend() == "sqlite"
    assert db_adapter.placeholder() == "?"
    assert db_adapter.is_postgres("postgresql://u:p@h/db") is True
    with db_adapter.connect(sqlite_path=db_file) as conn:
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO t (id) VALUES (1)")
        assert conn.execute("SELECT id FROM t").fetchone()[0] == 1


def test_auditd_parser_failed_auth():
    ev = auditd_parser.parse_auditd_line(SAMPLE_AUDITD)
    assert ev is not None
    assert ev["platform"] == "linux"
    assert ev["source"] == "auditd"
    assert ev["event_type"] == "user_auth"
    assert ev["severity"] == "high"
    assert ev["username"] == "root"
    assert ev["source_ip"] == "203.0.113.10"


def test_benchmark_runs_cleanly():
    res = run_benchmark(n=200)
    assert res["events"] == 200
    assert res["queue_eps"] > 0
    assert res["auditd_eps"] > 0
