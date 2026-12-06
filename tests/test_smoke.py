from logsentinel import __version__
from logsentinel.cli import main


def test_version():
    assert __version__ == "2.0.0"


def test_cli_help_runs(capsys):
    exit_code = main([])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "logsentinel" in captured.out