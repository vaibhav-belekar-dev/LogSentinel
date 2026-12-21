from pathlib import Path


def test_compose_supports_configurable_port():
    dc = Path("docker-compose.yml").read_text(encoding="utf-8")
    assert "${LOGSENTINEL_PORT:-8080}:8080" in dc


def test_app_has_v32_alerts_chips_and_curl():
    app_tsx = Path("frontend/src/App.tsx").read_text(encoding="utf-8")
    assert "ls_alerts" in app_tsx
    assert "Notification.requestPermission" in app_tsx
    assert "Copy cURL" in app_tsx
    assert "Filter Host:" in app_tsx
