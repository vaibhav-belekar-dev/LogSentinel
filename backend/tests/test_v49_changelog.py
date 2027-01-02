from pathlib import Path


def test_changelog_present_and_current() -> None:
    txt = Path("CHANGELOG.md").read_text(encoding="utf-8")
    assert "## v4.9.0" in txt
    assert "## v4.0.0" in txt
