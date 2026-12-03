from backend.app.services.correlator import correlate_events

def test_correlates_compromise_and_priv_esc():
    events = [
        {"hostname": "srv1", "username": "admin", "source": "auth", "message": "Failed password for admin"},
        {"hostname": "srv1", "username": "admin", "source": "auth", "message": "Accepted password for admin"},
        {"hostname": "srv1", "username": "admin", "source": "auth", "message": "sudo: admin : COMMAND=/bin/bash"},
    ]
    inc = correlate_events(events)
    assert len(inc) == 1
    assert inc[0]["severity"] == "critical"
    assert inc[0]["stages"] == ["Failed Logins", "Successful Login", "Privilege Escalation"]
    assert "T1110 Brute Force" in inc[0]["mitre"]
    assert "T1548 Abuse Elevation" in inc[0]["mitre"]

def test_correlates_custom_browser_rule():
    events = [{"message": "powershell -EncodedCommand ZQBjAGgAbwA=", "raw_event": ""}]
    rules = [{"rule_id": "RULE-ABC", "title": "Encoded PowerShell", "severity": "critical", "pattern": "(?i)-encodedcommand", "threshold": 1}]
    inc = correlate_events(events, custom_rules=rules)
    assert len(inc) == 1
    assert inc[0]["incident_id"] == "INC-RULE-ABC"