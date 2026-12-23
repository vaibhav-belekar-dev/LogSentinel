# LogSentinel SIEM (v3.7.0)

Open-source, cross-platform log analysis, threat detection, and SIEM platform for **Windows** and **Linux**, built with **FastAPI**, **OpenSearch**, **React + TypeScript**, **SQLite/PostgreSQL**, **Valkey Streams**, and **Docker Compose**.

## Choose Your Operating System
- **[Windows Guide (PowerShell + Event Logs + `.evtx`)](docs/WINDOWS.md)** - quick start: `.\scripts\run-windows.ps1`
- **[Linux Guide (Bash + `auth.log` + `nginx` + `auditd`)](docs/LINUX.md)** - quick start: `./scripts/run-linux.sh`
- **[Production Deployment Checklist (TLS / Caddy / Secrets)](docs/DEPLOYMENT.md)**

## Quickstart (Docker Compose)
    git clone https://github.com/vaibhav-belekar-dev/LogSentinel.git
    cd LogSentinel
    docker compose up -d --build

If port `8080` is already in use on Windows (e.g., Steam CEF), pick another host port:
    $env:LOGSENTINEL_PORT="8088"
    docker compose up -d --build

Optional distributed overrides:
- **Valkey Streams queue + async worker:** `docker compose -f docker-compose.yml -f docker-compose.valkey.yml up -d --build`
- **PostgreSQL metadata DB:** `docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build`

## Key Capabilities (Stages 1, 2 & 3)
- **Multi-Format Ingestion:** `auth.log`, Nginx/Apache, JSON, generic logs, Linux `auditd` (`auditd_parser.py`), and Windows `.evtx` binary files.
- **Cross-Platform Collectors:** Windows (`--event-ids` + dedup) and Linux (`--journald` / `--unit`) agents with `X-API-Key`, heartbeats, offline retry buffers, and admin key rotation/revocation.
- **Detection, Correlation & MITRE ATT&CK:** Multi-stage Attack Correlation Engine, live MITRE matrix (`/api/v1/mitre/matrix`), built-in rules pack, regex tester, and zero-dependency Sigma YAML/JSON import/export.
- **SOC Investigation Assistant:** Local, zero-cost incident explanations (`/api/v1/assistant/explain`) reusing response playbooks with risk scores, false-positive checks, pivot queries, and **Explain Incident** button in the Inspector.
- **Alerting, Reports & Exports:** Deduplicated Discord/Slack webhooks + delivery log, browser Notifications toggle, alert suppressions + `suppressed_count` badge, Markdown/HTML shift reports, and CSV/JSON exports.
- **Security & Multi-Tenancy:** PBKDF2-SHA256 + HS256 JWT auth, `admin`/`analyst` RBAC, sliding-window API rate limiter (`RATE_LIMIT_PER_MIN`), audit trail, SQLite backup/restore, `tenant_id` scoping (`/api/v1/tenants`), and Caddy TLS reverse proxy config.

## Verified Benchmarks (`scripts/benchmark.py`, 5,000 events)
- **EventQueue (in-memory):** `1,126,633.6` events/sec (`4.44 ms`)
- **Linux `auditd` parser:** `84,558.3` events/sec (`59.13 ms`)
- **Sliding-window rate limiter:** `1,175,557.8` checks/sec (`4.25 ms`)

## Testing & CI
- **66/66 pytest tests passing** with Docker/OpenSearch running: `pytest -v -p no:cacheprovider --basetemp=.pytest_tmp`
- **GitHub Actions CI** (`.github/workflows/ci.yml`) runs unit tests on Python 3.12 (`-k "not test_api"`) and builds the Vite/React frontend on Node 22.

## License
MIT - see `LICENSE`.
