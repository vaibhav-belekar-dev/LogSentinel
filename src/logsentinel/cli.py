from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from logsentinel import __version__
from logsentinel.detector import analyze_events
from logsentinel.parsers import parse_line
from logsentinel.reporter import render_report
from logsentinel.rules import CustomRule, load_rules


def _scan_lines(
    lines: list[str],
    target: str,
    fmt: str,
    threshold: int,
    output: str,
    out_file: str | None,
    fail_on_findings: bool,
    custom_rules: list[CustomRule] | None = None,
) -> int:
    non_empty = [ln for ln in lines if ln.strip()]
    events = [parse_line(ln, fmt=fmt) for ln in non_empty]
    findings = analyze_events(events, threshold=threshold, custom_rules=custom_rules)
    report = render_report(findings, total_lines=len(non_empty), target=target, output_fmt=output)

    if out_file:
        Path(out_file).write_text(report, encoding="utf-8")
        print(f"Report written to {out_file}")
    else:
        print(report)

    if fail_on_findings and any(f.severity in {"HIGH", "CRITICAL"} for f in findings):
        return 2
    return 0


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=["auto", "auth", "nginx", "json"], default="auto", help="Log format (default: auto)")
    p.add_argument("--threshold", type=int, default=5, help="Alert threshold for bursts/brute-force (default: 5)")
    p.add_argument("--rules", help="Optional path to custom JSON rules file")
    p.add_argument("--output", choices=["text", "json", "markdown"], default="text", help="Report output format")
    p.add_argument("--out-file", help="Optional path to save the report")
    p.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if HIGH/CRITICAL findings exist")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel — modular log analysis and anomaly detection CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan_p = subparsers.add_parser("scan", help="Scan a log file or stdin ('-')")
    scan_p.add_argument("path", help="Path to log file, or '-' to read from stdin")
    _add_common_args(scan_p)

    docker_p = subparsers.add_parser("docker", help="Analyze logs from a Docker container")
    docker_p.add_argument("container", help="Docker container name or ID")
    docker_p.add_argument("--tail", type=int, default=500, help="Number of recent lines to fetch (default: 500)")
    _add_common_args(docker_p)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    custom_rules: list[CustomRule] | None = None
    if args.rules:
        try:
            custom_rules = load_rules(args.rules)
        except Exception as exc:
            print(f"Error loading rules file: {exc}", file=sys.stderr)
            return 1

    if args.command == "scan":
        if args.path == "-":
            lines = sys.stdin.read().splitlines()
            target = "stdin"
        else:
            p = Path(args.path)
            if not p.is_file():
                print(f"Error: file not found: {args.path}", file=sys.stderr)
                return 1
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            target = str(p)
        return _scan_lines(lines, target, args.format, args.threshold, args.output, args.out_file, args.fail_on_findings, custom_rules)

    if args.command == "docker":
        try:
            proc = subprocess.run(
                ["docker", "logs", "--tail", str(args.tail), args.container],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except FileNotFoundError:
            print("Error: 'docker' CLI not found on PATH.", file=sys.stderr)
            return 1

        if proc.returncode != 0:
            print(f"Error reading Docker logs: {proc.stderr.strip()}", file=sys.stderr)
            return 1

        combined = (proc.stdout + "\n" + proc.stderr).splitlines()
        return _scan_lines(combined, f"docker:{args.container}", args.format, args.threshold, args.output, args.out_file, args.fail_on_findings, custom_rules)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())