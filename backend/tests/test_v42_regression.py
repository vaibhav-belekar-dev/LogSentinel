from pathlib import Path
from unittest.mock import patch
import backend.app.services.event_queue as eq


def test_requirements_include_valkey_and_postgres_drivers() -> None:
    reqs = Path("backend/requirements.txt").read_text(encoding="utf-8").lower()
    assert "redis" in reqs
    assert "psycopg" in reqs


def test_valkey_compose_enables_event_queue() -> None:
    compose = Path("docker-compose.valkey.yml").read_text(encoding="utf-8")
    assert "USE_EVENT_QUEUE=true" in compose


def test_get_queue_lazy_init_reads_env() -> None:
    old = eq._default_queue
    eq._default_queue = None
    try:
        with patch.dict("os.environ", {"VALKEY_URL": ""}):
            q = eq.get_queue()
            assert q.backend == "memory"
            assert q.valkey_url == ""
    finally:
        eq._default_queue = old
