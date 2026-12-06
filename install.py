#!/usr/bin/env python3
"""Interactive installer for LogSentinel SIEM (Windows / Linux / Both)."""

from pathlib import Path
import subprocess
import sys


def main() -> int:
    print("=== LogSentinel SIEM Installer ===")
    print("Choose your primary LogSentinel mode:")
    print("  1) Windows LogSentinel (Event IDs, Security/System, .evtx)")
    print("  2) Linux LogSentinel   (auth.log, sshd, sudo, Nginx, JSON)")
    print("  3) Both                (Unified All SIEM)")

    choice = input("Enter choice [1/2/3] (default 3): ").strip() or "3"
    mode = {"1": "windows", "2": "linux", "3": "all"}.get(choice, "all")

    Path(".env").write_text(f"LOGSENTINEL_MODE={mode}\n", encoding="utf-8")
    print(f"\nSaved LOGSENTINEL_MODE={mode} to .env")
    print("Starting LogSentinel SIEM via Docker Compose...")

    code = subprocess.call(["docker", "compose", "up", "-d", "--build"])
    if code != 0:
        print("Docker Compose failed. Ensure Docker is running and retry.", file=sys.stderr)
        return code

    print("\nLogSentinel SIEM is ready at: http://127.0.0.1:8080")
    if mode == "windows":
        print("Next (optional live collector): .\\.venv\\Scripts\\python.exe collectors\\windows\\agent.py --log System --interval 10")
    elif mode == "linux":
        print("Next (optional live collector): .venv/bin/python collectors/linux/agent.py /var/log/auth.log")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())