from pathlib import Path
from backend.app.main import app


def test_simulate_attack_route_registered() -> None:
    paths = {getattr(r, "path", "") for r in app.routes}
    assert "/api/v1/demo/simulate-attack" in paths
    assert "/api/v1/webhooks/deliveries" in paths


def test_readme_has_ci_badge() -> None:
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "actions/workflows/ci.yml/badge.svg" in readme


def test_html_report_route_registered() -> None:
    paths = {getattr(r, "path", "") for r in app.routes}
    assert "/api/v1/reports/html" in paths
