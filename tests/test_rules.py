import json
from logsentinel.cli import main


def test_custom_rules_cli(tmp_path, capsys):
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        json.dumps([
            {
                "id": "CUSTOM_SQLI",
                "title": "Possible SQL injection attempt",
                "severity": "HIGH",
                "pattern": r"(?i)(union[\s+]+select|or[\s+]+1=1)",
                "threshold": 1,
            }
        ]),
        encoding="utf-8",
    )
    log_file = tmp_path / "web.log"
    log_file.write_text(
        '10.0.0.5 - - [30/Nov/2026:20:15:00 +0530] "GET /search?q=1+OR+1=1 HTTP/1.1" 200 512 "-" "curl/8.0"\n',
        encoding="utf-8",
    )

    code = main(["scan", str(log_file), "--rules", str(rules_file), "--output", "json"])
    captured = capsys.readouterr()
    assert code == 0
    data = json.loads(captured.out)
    assert any(f["rule_id"] == "CUSTOM_SQLI" for f in data["findings"])