import json
from logsentinel.cli import main


def test_scan_file_json_and_fail_flag(tmp_path, capsys):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            f"Nov 30 20:10:0{i} srv sshd[100]: Failed password for invalid user root from 198.51.100.9 port 4000{i} ssh2"
            for i in range(5)
        ),
        encoding="utf-8",
    )

    code = main(["scan", str(log_file), "--threshold", "5", "--output", "json", "--fail-on-findings"])
    captured = capsys.readouterr()
    assert code == 2
    data = json.loads(captured.out)
    assert data["finding_count"] == 1
    assert data["findings"][0]["rule_id"] == "AUTH_BRUTE_FORCE"


def test_scan_missing_file_returns_1(capsys):
    code = main(["scan", "does_not_exist.log"])
    captured = capsys.readouterr()
    assert code == 1
    assert "not found" in captured.err