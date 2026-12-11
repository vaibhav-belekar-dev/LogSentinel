from unittest.mock import patch
from backend.app.services.threat_intel import classify_ip
from collectors.linux.agent import fetch_journald_lines
from collectors.windows.agent import fetch_win_events


def test_asn_region_enrichment():
    tor = classify_ip("185.220.101.5")
    assert tor["asn"] == "AS205100"
    assert tor["region"] == "DE / EU"
    priv = classify_ip("192.168.1.50")
    assert priv["asn"] == "RFC1918"
    assert priv["scope"] == "private"


def test_collector_journald_and_win_event_filter():
    with patch("subprocess.check_output", return_value="2026-12-11T10:00:00Z srv sshd[1]: Failed password\n"):
        lines = fetch_journald_lines("sshd", 10)
        assert len(lines) == 1
    with patch("subprocess.check_output", return_value='{"Id":4625,"LevelDisplayName":"Error","Message":"Logon failure"}') as m:
        evs = fetch_win_events("Security", 5, [4625, 4624])
        assert len(evs) == 1
        assert "4625,4624" in m.call_args[0][0][3]
