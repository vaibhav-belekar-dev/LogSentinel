from logsentinel.parsers import parse_line


def test_parse_auth_failed_ssh():
    line = "Nov 30 20:10:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 55123 ssh2"
    ev = parse_line(line)
    assert ev.source == "auth"
    assert ev.level == "WARN"
    assert ev.ip == "192.168.1.50"
    assert ev.user == "admin"
    assert ev.timestamp is not None


def test_parse_nginx_404():
    line = '10.0.0.15 - - [30/Nov/2026:20:15:00 +0530] "GET /wp-login.php HTTP/1.1" 404 153 "-" "curl/8.0"'
    ev = parse_line(line)
    assert ev.source == "nginx"
    assert ev.level == "WARN"
    assert ev.ip == "10.0.0.15"
    assert ev.path == "/wp-login.php"
    assert ev.status_code == 404


def test_parse_json_error():
    line = '{"timestamp": "2026-11-30T20:15:00Z", "level": "ERROR", "message": "DB timeout", "ip": "10.0.0.8"}'
    ev = parse_line(line)
    assert ev.source == "json"
    assert ev.level == "ERROR"
    assert ev.message == "DB timeout"
    assert ev.ip == "10.0.0.8"


def test_parse_generic_fallback():
    line = "2026-11-30 ERROR unhandled exception from 172.16.0.4"
    ev = parse_line(line)
    assert ev.source == "generic"
    assert ev.level == "ERROR"
    assert ev.ip == "172.16.0.4"