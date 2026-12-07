#!/usr/bin/env python3
"""Interactive installer for LogSentinel SIEM (Windows / Linux / Both)."""

from getpass import getpass
from pathlib import Path
import secrets
import subprocess
import sys


def prompt_password(role_label: str) -> str:
    while True:
        pw = getpass(f"Set {role_label} password (leave blank to auto-generate): ").strip()
        if not pw:
            pw = secrets.token_urlsafe(12)
            print(f"Generated {role_label} password: {pw}")
            return pw
        confirm = getpass(f"Re-enter {role_label} password: ").strip()
        if pw == confirm:
            return pw
        print("Passwords do not match. Please try again.")


def main() -> int:
    print("=== LogSentinel SIEM Installer ===")
    print("Choose your primary LogSentinel mode:")
    print("  1) Windows LogSentinel (Event IDs, Security/System, .evtx)")
    print("  2) Linux LogSentinel   (auth.log, sshd, sudo, Nginx, JSON)")
    print("  3) Both                (Unified All SIEM)")

    choice = input("Enter choice [1/2/3] (default 3): ").strip() or "3"
    mode = {"1": "windows", "2": "linux", "3": "all"}.get(choice, "all")

    admin_pw = prompt_password("Admin")
    analyst_pw = prompt_password("Analyst")
    jwt_secret = secrets.token_hex(32)

    env_content = (
        f"LOGSENTINEL_MODE={mode}\n"
        f"REQUIRE_DASHBOARD_AUTH=true\n"
        f"LOGSENTINEL_ADMIN_PASSWORD={admin_pw}\n"
        f"LOGSENTINEL_ANALYST_PASSWORD={analyst_pw}\n"
        f"LOGSENTINEL_JWT_SECRET={jwt_secret}\n"
    )
    Path(".env").write_text(env_content, encoding="utf-8")
    print(f"\nSaved configuration and credentials to .env (mode={mode}).")
    print("Starting LogSentinel SIEM via Docker Compose...")

    code = subprocess.call(["docker", "compose", "up", "-d", "--build"])
    if code != 0:
        print("Docker Compose failed. Ensure Docker is running and retry.", file=sys.stderr)
        return code

    print("\nLogSentinel SIEM is ready at: http://127.0.0.1:8080")
    print("Sign in with username 'admin' or 'analyst' using the passwords above.")
    if mode == "windows":
        print(r"Next (optional live collector): .\.venv\Scripts\python.exe collectors\windows\agent.py --log System --interval 10")
    elif mode == "linux":
        print("Next (optional live collector): python3 collectors/linux/agent.py --log /var/log/auth.log --interval 10")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
