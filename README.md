# LogSentinel SIEM (v3.0.0)

Open-source, cross-platform log analysis, anomaly detection, and SIEM platform for **Windows** and **Linux**, built with **FastAPI**, **OpenSearch**, **React + TypeScript**, **SQLite**, and **Docker Compose**.

## Choose Your Operating System
- **[Windows Guide (PowerShell + Event Logs + `.evtx`)](docs/WINDOWS.md)** - quick start: `.\scripts\run-windows.ps1`
- **[Linux Guide (Bash + `auth.log` + `nginx`)](docs/LINUX.md)** - quick start: `./scripts/run-linux.sh`

## Universal Docker Quickstart
    git clone https://github.com/vaibhav-belekar-dev/LogSentinel.git
    cd LogSentinel
    docker compose up -d --build

Open **http://localhost:8080** (React + TypeScript Obsidian Slate Console) or **http://localhost:8080/classic** (single-file HTML fallback). `docker-compose.yml` waits for OpenSearch to report healthy before starting the backend.

## Key Features (v3.0.0)
- **Multi-Format Ingestion:** `auth.log`, Nginx/Apache, JSON, generic logs, and Windows `.evtx` binary files.
- **Cross-Platform Collectors:** Windows (`--event-ids` + dedup) and Linux (`--journald` / `--unit`) agents with `X-API-Key`, heartbeats, and offline retry buffers.
- **MITRE ATT&CK Correlation:** Multi-stage correlation with live matrix (`GET /api/v1/mitre/matrix`).
- **Detection Rules & Sigma:** Built-in rules pack, regex tester, toggles, and zero-dependency Sigma YAML/JSON import/export.
- **SOC Response & Reporting:** Incident triage (`open`/`investigating`/`resolved`), playbooks, evidence bundles, Markdown & HTML shift reports, and scheduler config.
- **Alerting & Suppressions:** Deduplicated Discord/Slack webhooks with delivery log (`webhook_deliveries`) and suppression windows wired into `GET /api/v1/incidents`.
- **Threat Intel & Asset Risk:** Offline CIDR ASN/region lookup, malicious IP watchlist, host risk scores (`0-100`), and event deduplication (`xN` badges).
- **Security & Operations:** PBKDF2-SHA256 + HS256 JWT auth, `admin`/`analyst` RBAC, audit logs, SQLite backup/restore, and `/api/v1/admin/metrics`.

## Dashboard Authentication
When `REQUIRE_DASHBOARD_AUTH=true` (default in `docker-compose.yml`):
- **Admin** (`admin` / `admin123`): Full access (rules, webhooks, suppressions, users, backup/restore, retention).
- **Analyst** (`analyst` / `analyst123`): Log search, investigation, triage, and reports.
- Override via `LOGSENTINEL_ADMIN_PASSWORD`, `LOGSENTINEL_ANALYST_PASSWORD`, and `LOGSENTINEL_JWT_SECRET`.

## Core API Highlights
| Area | Endpoints |
| --- | --- |
| Search & Streams | `POST /api/v1/logs/upload`, `GET /api/v1/events/dedup`, `WS /ws/events` |
| Incidents & MITRE | `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}/bundle`, `GET /api/v1/mitre/matrix`, `GET /api/v1/playbooks` |
| Rules & Sigma | `GET/POST /api/v1/rules`, `POST /api/v1/rules/test`, `POST /api/v1/rules/import-sigma`, `GET /api/v1/rules/export` |
| Alerts & Suppressions | `GET/POST/DELETE /api/v1/webhooks`, `GET /api/v1/webhooks/deliveries`, `GET/POST/DELETE /api/v1/suppressions` |
| Agents & Hosts | `GET /api/v1/agents`, `POST /api/v1/agents/heartbeat`, `GET /api/v1/hosts` |
| Reports & Admin | `GET /api/v1/reports/summary`, `GET /api/v1/reports/html`, `GET /api/v1/admin/metrics`, `GET /api/v1/admin/backup` |

## Testing & CI
- **51/51 pytest tests passing** with Docker/OpenSearch running: `pytest -v -p no:cacheprovider --basetemp=.pytest_tmp`
- **GitHub Actions CI** (`.github/workflows/ci.yml`) runs unit tests on Python 3.12 (`-k "not test_api"`) and builds the Vite/React frontend on Node 22.

## License
MIT - see `LICENSE`.
