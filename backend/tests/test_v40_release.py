from pathlib import Path


def test_v40_ui_and_docs():
    app_tsx = Path("frontend/src/App.tsx").read_text(encoding="utf-8")
    assert "explainErr" in app_tsx
    assert "Could this be normal?" in app_tsx
    assert "API Online" in app_tsx
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "v4.0.0" in readme and "INTERVIEW_GUIDE.md" in readme and "simulate_attack.py" in readme
