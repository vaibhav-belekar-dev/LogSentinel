from pathlib import Path
from logsentinel.detector import analyze_events
from logsentinel.parsers import parse_line


def _load(path: str):
    return [parse_line(ln) for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_linux_mitre_ids() -> None:
    by_id = {f.rule_id: f.mitre_id for f in analyze_events(_load("samples/attack_linux_ssh_privesc.log"))}
    assert by_id["CREDENTIAL_FILE_ACCESS"] == "T1003.008"
    assert by_id["REVERSE_SHELL_INDICATOR"] == "T1059"
    assert by_id["CRON_PERSISTENCE"] == "T1053.003"
    assert by_id["SUDO_AUDIT"] == "T1548.003"


def test_windows_mitre_ids() -> None:
    by_id = {f.rule_id: f.mitre_id for f in analyze_events(_load("samples/attack_windows_kerb_ps.log"))}
    assert by_id["CREDENTIAL_DUMPING"] == "T1003"
    assert by_id["ENCODED_POWERSHELL"] == "T1059.001"
    assert by_id["WIN_FAILED_LOGON"] == "T1110"
