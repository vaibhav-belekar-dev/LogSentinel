# LogSentinel SIEM — Linux Guide

## Prerequisites
- **Docker** & **Docker Compose** (Ubuntu, Debian, Kali, etc.)
- Optional (for local CLI/agent): **Python 3.12+**

## 1. One-Command Start (Docker)
Open a terminal in the `LogSentinel` folder:

    chmod +x scripts/run-linux.sh
    ./scripts/run-linux.sh

Open **http://127.0.0.1:8080** in your browser.

## 2. Live Linux Log Collector
Create a virtual environment once:

    python3 -m venv .venv
    .venv/bin/pip install -e ".[dev]" -r backend/requirements.txt

Start the SIEM + live **Linux `auth.log`** collector:

    ./scripts/run-linux.sh --with-agent /var/log/auth.log

## 3. Linux CLI Usage
    .venv/bin/logsentinel scan samples/demo.log --output markdown