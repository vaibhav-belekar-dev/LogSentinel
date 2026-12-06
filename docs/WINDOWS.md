# LogSentinel SIEM — Windows Guide

## Prerequisites
- Windows 10/11 with **Docker Desktop** running
- Optional (for local CLI/agent): **Python 3.12+**

## 1. One-Command Start (Docker)
Open **PowerShell** in the `LogSentinel` folder:

    .\scripts\run-windows.ps1

Open **http://127.0.0.1:8080** in your browser.

## 2. Live Windows Event Log Collector
Create a virtual environment once:

    py -3.12 -m venv .venv
    .\.venv\Scripts\pip.exe install -e ".[dev]" -r backend\requirements.txt

Start the SIEM + live **Windows System/Security Event Log** collector:

    .\scripts\run-windows.ps1 -WithAgent -LogName System -Interval 10

*(Run PowerShell as Administrator to read the `Security` log, or upload `.evtx` files directly in the Web Console.)*

## 3. Windows CLI Usage
    .\.venv\Scripts\logsentinel.exe scan samples\demo.log --output markdown