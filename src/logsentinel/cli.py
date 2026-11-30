import argparse
from logsentinel import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel — log analysis and anomaly detection CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.parse_args(argv)
    print(f"LogSentinel v{__version__} ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
