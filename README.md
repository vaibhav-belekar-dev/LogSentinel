# LogSentinel SIEM (v4.3.0)

[![LogSentinel CI](https://github.com/vaibhav-belekar-dev/LogSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/vaibhav-belekar-dev/LogSentinel/actions/workflows/ci.yml)

Open-source, cross-platform log analysis, threat detection, and SIEM platform for **Windows** and **Linux**, built with **FastAPI**, **OpenSearch**, **React + TypeScript**, **SQLite/PostgreSQL**, **Valkey Streams**, and **Docker Compose**.

## Screenshots
![LogSentinel Console](docs/screenshots/console-inspector.png)

![Plain-English SOC Assistant - Explain Incident](docs/screenshots/explain-incident.png)

## Architecture
    Windows Event Logs / .evtx  +  Linux auth.log / journald / auditd
      -> FastAPI Ingestion (X-API-Key, Sliding-Window Rate Limiter, Validation)
      -> Optional Valkey Streams Queue + Async Worker (docker-compose.valkey.yml)
      -> Enrichment (ASN/Region Intel, Dedup, Normalization)
      -> OpenSearch (Search + Timelines) + SQLite/PostgreSQL (Metadata)
      -> Attack Correlation Engine + Custom/Sigma Rules + MITRE ATT&CK Matrix
      -> React/TypeScript Console (WS Live Tail, Browser Alerts, Plain-English SOC Assistant)

## Quickstart (Docker Compose)
    git clone https://github.com/vaibhav-belekar-dev/LogSentinel.git
    cd LogSentinel
    $env:LOGSENTINEL_PORT="8088"
    docker compose up -d --build

Open **http://127.0.0.1:8088** (defaults to `8080` if `LOGSENTINEL_PORT` is unset; `8088` avoids Steam CEF on Windows).

### 5-Second Live Attack Demo
    python scripts/simulate_attack.py --url http://127.0.0.1:8088

Fires multi-stage Linux (`auditd` + SSH brute force -> login -> `sudo /bin/cat /etc/shadow`) and Windows (`4625`) events into LogSentinel. Click any row and press **Explain Incident** for a plain-English explanation, response steps, false-positive checks, and one-click pivot chips.

## Documentation
- **[Windows Guide](docs/WINDOWS.md)** | **[Linux Guide](docs/LINUX.md)**
- **[Production Deployment Checklist (TLS / Caddy / Secrets)](docs/DEPLOYMENT.md)**
- **[Cybersecurity Internship Interview Guide](docs/INTERVIEW_GUIDE.md)**

## Optional Distributed Overrides
- **Valkey Streams queue + async worker:** `docker compose -f docker-compose.yml -f docker-compose.valkey.yml up -d --build`
- **PostgreSQL metadata DB:** `docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build`

## Key Features (v4.0.0)
- **Ingestion & Collectors:** `auth.log`, Nginx/Apache, JSON, Linux `auditd` (`POST /api/v1/logs/auditd`), Windows `.evtx`, heartbeats, offline retry buffers, and admin key rotation/revocation.
- **Detection & Threat Intel:** Multi-stage Attack Correlation Engine, live MITRE ATT&CK matrix, regex tester, zero-dependency Sigma YAML/JSON import/export, offline CIDR ASN/region lookup, and host risk scores (`0-100`).
- **Plain-English SOC Assistant:** Explains 15+ event types and incidents in beginner-friendly language (`POST /api/v1/assistant/explain`) with risk scores, playbook steps, **Could this be normal?** checks, and pivot queries.
- **Security, Ops & Multi-Tenancy:** PBKDF2-SHA256 + HS256 JWT RBAC, API rate limiting (`RATE_LIMIT_PER_MIN`), audit trail, backup/restore, background retention/digest scheduler, webhooks + delivery log, suppressions, CSV/JSON exports, and Tenant Management UI (`/api/v1/tenants`).
- **Console UX:** WebSocket Live Tail, live **API Online/Offline** health pill, browser Notifications toggle, removable query filter chips, Copy JSON/cURL, and Dark/Light theme.

## Verified Benchmarks (`scripts/benchmark.py`, 5,000 events)
- **EventQueue (in-memory):** `1,126,633.6` events/sec (`4.44 ms`)
- **Linux `auditd` parser:** `84,558.3` events/sec (`59.13 ms`)
- **Sliding-window rate limiter:** `1,175,557.8` checks/sec (`4.25 ms`)

## Testing & CI
- **71/71 pytest tests passing** with Docker/OpenSearch running.
- **GitHub Actions CI** (`.github/workflows/ci.yml`) runs unit tests on Python 3.12 (`-k "not test_api"`) and builds the Vite/React frontend on Node 22.

## License
MIT - see `LICENSE`.
