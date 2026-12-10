# LogSentinel SIEM

Open-source log analysis, anomaly detection, and SIEM platform built with **FastAPI**, **OpenSearch**, **React + TypeScript**, and **Docker Compose**.

## Choose Your Operating System
- **[Windows Guide (PowerShell + Event Logs + `.evtx`)](docs/WINDOWS.md)** — quick start: `.\scripts\run-windows.ps1`
- **[Linux Guide (Bash + `auth.log` + `nginx`)](docs/LINUX.md)** — quick start: `./scripts/run-linux.sh`

## Universal Docker Quickstart

    git clone https://github.com/vaibhav-belekar-dev/LogSentinel.git
    cd LogSentinel
    docker compose up -d --build

Open **http://localhost:8080** (React + TypeScript Obsidian Slate Console) or **http://localhost:8080/classic** (single-file HTML console):
- **4-Zone Layout:** Collapsible Facet Sidebar (colored severity bars, services, status codes, drag resizers), 50-bucket stacked timeline histogram with drag-zoom & annotations, monospace Log Stream, and slide-over JSON Inspector.
- **Attack Correlation Engine:** Links multi-stage events (`Failed Logins -> Successful Login -> Privilege Escalation`) with **MITRE ATT&CK** tags (`T1110`, `T1078`, `T1548`, `T1595`).
- **Custom Rules & Alert Webhooks:** Manage regex rules and Discord/Slack webhooks directly from the UI.
- **Multi-Format Ingestion:** Supports `auth.log`, Nginx/Apache, JSON, generic logs, and Windows `.evtx` binary files.

## Dashboard Authentication (v2.1.0)
When `REQUIRE_DASHBOARD_AUTH=true` (enabled by default in `docker-compose.yml`), the SIEM console requires sign-in:
- **Admin** (`admin` / `admin123`): Full access (manage rules, webhooks, and alerts).
- **Analyst** (`analyst` / `analyst123`): Read-only access to rules/webhooks, full log search & investigation.
- Override defaults via `LOGSENTINEL_ADMIN_PASSWORD`, `LOGSENTINEL_ANALYST_PASSWORD`, and `LOGSENTINEL_JWT_SECRET`.

## SOC Operations (v2.2.0)
- **User Management:** Admins can add/remove `admin` and `analyst` accounts via **Account**; all users can update their password.
- **Incident Triage:** Track correlated incidents as `open`, `investigating`, or `resolved` with analyst notes via **Triage**.
- **Saved Searches:** Run, save, and manage Windows/Linux investigation queries via **Searches**.

## Monitoring & Reporting (v2.3.0)
- **Agents Health:** Track Windows & Linux collectors (`online` / `offline`, `last_seen`) via **Agents**.
- **SOC Shift Reports:** Export a Markdown or JSON summary via **Report** or `GET /api/v1/reports/summary`.
- **Rule Tester & Toggle:** Validate regex patterns against sample logs and pause/resume rules via **Rules**.

## Auditing & Threat Intel (v2.4.0)
- **Audit Log:** Track logins, user changes, rule toggles, and incident triage via **Audit** (Admin-only).
- **Collector Heartbeats:** Windows and Linux agents report live heartbeats automatically so host status stays up to date.
- **Threat Intel Watchlist:** Classify private/public IPs and flag known malicious IPs via **Intel** (`/api/v1/intel/lookup`).

## MITRE ATT&CK Coverage (v2.5.0)
- **Coverage Matrix:** Inspect active rule coverage and incident hits per MITRE ATT&CK technique via **MITRE** (`/api/v1/mitre/matrix`).
- **Compact L-Menu:** Click `^` in the bottom-right console pill to expand SOC tools vertically and session/admin actions horizontally.
