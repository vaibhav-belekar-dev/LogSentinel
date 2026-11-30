from logsentinel import __version__
from logsentinel.cli import main


def test_version():
    assert __version__ == "0.1.0"


def test_cli_runs(capsys):
    exit_code = main([])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "LogSentinel v0.1.0 ready." in captured.out
