from pathlib import Path
from logsentinel.detector import analyze_events
from logsentinel.parsers import parse_line


def _load(path: str):
    return [parse_line(ln) for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_linux_attack_pack_detections() -> None:
    ids = {f.rule_id for f in analyze_events(_load("samples/attack_linux_ssh_privesc.log"))}
    assert "CREDENTIAL_FILE_ACCESS" in ids
    assert "REVERSE_SHELL_INDICATOR" in ids
    assert "CRON_PERSISTENCE" in ids


def test_windows_attack_pack_detections() -> None:
    ids = {f.rule_id for f in analyze_events(_load("samples/attack_windows_kerb_ps.log"))}
    assert "ENCODED_POWERSHELL" in ids
    assert "CREDENTIAL_DUMPING" in ids
    assert "WIN_FAILED_LOGON" in ids
