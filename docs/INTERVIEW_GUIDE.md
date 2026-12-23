# LogSentinel SIEM - Cybersecurity Internship Interview Guide

## 1. 60-Second Elevator Pitch
LogSentinel is an open-source, cross-platform SIEM I built in Python (FastAPI), OpenSearch, React/TypeScript, and Docker Compose to collect, normalize, correlate, and explain Windows and Linux security events. Instead of just displaying logs, it links multi-stage attacks (like brute force -> successful login -> privilege escalation) into MITRE ATT&CK-mapped incidents, explains why they matter using a local SOC investigation assistant, and includes RBAC, webhooks, Sigma rule interop, rate limiting, and optional Valkey/PostgreSQL overrides.

## 2. Architecture Flow
Endpoints (Windows Event Logs/.evtx + Linux auth.log/journald/auditd)
  -> FastAPI Ingestion (X-API-Key, rate limiting, validation)
  -> Optional Valkey Streams Queue + Async Worker
  -> Parsing, Normalization & Enrichment (ASN/region, threat intel, dedup)
  -> OpenSearch (events, date_histogram timeline) + SQLite/PostgreSQL (metadata)
  -> Attack Correlation Engine + Sigma/Custom Rules + MITRE ATT&CK Matrix
  -> React/TypeScript Console (WebSocket Live Tail, Browser Alerts, Inspector, Triage)

## 3. Key Engineering Trade-offs (Great Interview Answers)
- **OpenSearch instead of a custom search engine:** Reliable inverted indexing, full-text search, and `date_histogram` aggregations out of the box—so effort focused on detection, correlation, and investigation UX.
- **Dual-mode SQLite/PostgreSQL & Memory/Valkey:** Keeps local setup lightweight and free (single laptop, zero paid services) while supporting horizontal production scaling via optional compose overrides (`docker-compose.valkey.yml`, `docker-compose.postgres.yml`).
- **Zero-dependency Sigma importer & local SOC assistant:** No paid API keys or heavy dependencies required; everything runs offline and reproducibly.

## 4. Real Measured Benchmarks (5,000 events, `scripts/benchmark.py`)
- **In-memory EventQueue:** `1,126,633.6` events/sec (`4.44 ms`)
- **Linux `auditd` parser:** `84,558.3` events/sec (`59.13 ms`)
- **Sliding-window rate limiter:** `1,175,557.8` checks/sec (`4.25 ms`)

## 5. Common Interview Questions & Short Answers
- **How do you prevent alert fatigue?** Event deduplication (`xN` badges), alert suppression/maintenance windows wired into `/api/v1/incidents`, and multi-stage correlation instead of one alert per event.
- **How is the platform itself secured?** PBKDF2-SHA256 + HS256 JWT RBAC (`admin`/`analyst`), `X-API-Key` agent auth with key rotation/revocation, sliding-window API rate limiting (`429` + `X-RateLimit-*`), audit trail, and Caddy TLS reverse proxy config.
- **How do you handle reliability?** Offline retry buffers on collectors, Docker OpenSearch healthcheck (`service_healthy`), backup/restore JSON endpoints, and 66+ automated pytest tests plus GitHub Actions CI.
