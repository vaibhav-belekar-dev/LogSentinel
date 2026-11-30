from logsentinel.detector import analyze_events
from logsentinel.parsers import parse_line


def test_detects_ssh_brute_force():
    lines = [
        f"Nov 30 20:10:0{i} srv sshd[100]: Failed password for invalid user admin from 203.0.113.10 port 5000{i} ssh2"
        for i in range(5)
    ]
    findings = analyze_events((parse_line(l) for l in lines), threshold=5)
    assert any(f.rule_id == "AUTH_BRUTE_FORCE" and f.severity == "HIGH" and f.count == 5 for f in findings)


def test_detects_sensitive_web_probe():
    lines = [
        '198.51.100.7 - - [30/Nov/2026:20:15:00 +0530] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"'
    ]
    findings = analyze_events((parse_line(l) for l in lines), threshold=5)
    assert any(f.rule_id == "WEB_SCANNER_PROBE" and f.severity == "HIGH" for f in findings)


def test_detects_critical_and_error_burst():
    lines = [
        '{"level": "CRITICAL", "message": "Out of memory"}',
        '{"level": "ERROR", "message": "Timeout 1"}',
        '{"level": "ERROR", "message": "Timeout 2"}',
        '{"level": "ERROR", "message": "Timeout 3"}',
    ]
    findings = analyze_events((parse_line(l) for l in lines), threshold=3)
    rule_ids = {f.rule_id for f in findings}
    assert "CRITICAL_LOG_EVENTS" in rule_ids
    assert "APP_ERROR_BURST" in rule_ids