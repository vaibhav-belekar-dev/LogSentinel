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
