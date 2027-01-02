## v4.9.0 (Released - 2027-01-02) - Rule Badge Fix & CHANGELOG.md
- Fixed clipped MITRE ATT&CK pills on long Custom Detection Rule titles in frontend/src/App.tsx (flexShrink: 0 + hover tooltip).
- Added CHANGELOG.md (v4.0.0-v4.9.0) and backend/tests/test_v49_changelog.py (85 total tests).

## v4.8.0 (Released - 2026-12-31) - Live Upload Findings Banner with MITRE Badges
- Added instant color-coded Upload Findings banner below the header in frontend/src/App.tsx displaying severity, rule title, MITRE ATT&CK ID, and count right after log upload (84 total tests).

## v4.7.0 (Released - 2026-12-31) - MITRE ATT&CK Tagging on Upload Findings
- Added optional mitre_id field on Finding (src/logsentinel/models.py) and MITRE_MAP across all detector rules (T1003, T1003.008, T1059, T1059.001, T1053.003, T1110, T1548.003, T1595.003).
- Exposed mitre_id in POST /api/v1/logs/upload findings response (verified live on both attack sample packs).
- Added backend/tests/test_v47_mitre.py (84 total tests).

## v4.6.0 (Released - 2026-12-30) - High-Signal Detection Engine Upgrade
- Added 6 real-world attack signatures in src/logsentinel/detector.py: CREDENTIAL_FILE_ACCESS, REVERSE_SHELL_INDICATOR, CRON_PERSISTENCE, ENCODED_POWERSHELL, CREDENTIAL_DUMPING, WIN_FAILED_LOGON.
- Verified live on both samples/attack_linux_ssh_privesc.log and samples/attack_windows_kerb_ps.log + backend/tests/test_v46_detector.py (82 total tests).

## v4.5.0 (Released - 2026-12-30) - Full API UI Coverage
- Added purple Paste auditd drawer wired to POST /api/v1/logs/auditd and Dedup Check button wired to GET /api/v1/events/dedup.
- Added backend/tests/test_v45_coverage.py (80 total tests, 77 CI unit tests passing).

## v4.4.0 (Released - 2026-12-30) - Attack Sample Packs
- Added samples/attack_linux_ssh_privesc.log and samples/attack_windows_kerb_ps.log + test_v44_samples.py (79 total tests).

## v4.3.1 (Released - 2026-12-28) - 1-Click Shift Report Button
- Added green Shift Report header button wired to GET /api/v1/reports/html (verified live 200 OK).

## v4.3.0 (Released - 2026-12-28) - 1-Click Attack Simulator, Webhook History UI & CI Badge
- Added admin-protected `POST /api/v1/demo/simulate-attack` endpoint in `backend/app/main.py` and red **Simulate Attack** button in `frontend/src/App.tsx`.
- Added **History** toggle and compact delivery status list inside the **Alert Webhooks** card (`GET /api/v1/webhooks/deliveries`).
- Added live GitHub Actions CI status badge to `README.md` and `backend/tests/test_v43_features.py` (`76/76` pytest passing).

## v4.2.0 (Released - 2026-12-27) - Valkey Streams Fix, Live Postgres & Explain Incident Screenshot
- Added `redis>=5.0` and `psycopg[binary]>=3.1` to `backend/requirements.txt`.
- Enabled `USE_EVENT_QUEUE=true` in `docker-compose.valkey.yml`.
- Fixed `get_queue()` in `backend/app/services/event_queue.py` to lazily read `VALKEY_URL` instead of hardcoding `valkey_url=""`.
- Verified live end-to-end: **FastAPI -> Valkey Streams (`XLEN=4`) -> Worker (`backend=valkey`)** and **PostgreSQL 16.16** connection via `psycopg`.
- Added `docs/screenshots/explain-incident.png` and embedded it in `README.md`.

## v4.1.0 (Released - 2026-12-27) - Agent Key Lifecycle UI & README Screenshot
- Added one-click **Rotate Key** and **Revoke** buttons, **REVOKED** badge, and inline feedback banner to the **Registered Agents** card in `frontend/src/App.tsx` (verified live).
- Added `docs/screenshots/console-inspector.png` and embedded it in `README.md`.

# LogSentinel SIEM — Project Progress

## Released: v2.0.0 (Production Open-Source Release)
- [x] Core CLI & parsers (`auth.log`, Nginx, JSON, generic, Windows `.evtx`) + custom JSON rules
- [x] Multi-stage Docker Compose (`opensearch` + `backend` building `frontend/dist` inside Docker)
- [x] React + TypeScript Obsidian Slate Console served at `/` (classic HTML fallback at `/classic`)
- [x] Real-time WebSocket streaming (`/ws/events`), Windows Security/Sysmon enrichment, MITRE ATT&CK Correlation Engine, Custom Rules API, Discord/Slack Webhooks
- [x] Auto-registering Windows & Linux collector agents (`X-API-Key` + offline retry buffer)
- [x] 23/23 pytest tests passing + GitHub Actions CI + full docs (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, MIT `LICENSE`)

## v2.1.0 (Current)
- **Built-in Detection Rules Pack:** Seeded default Windows Sysmon & Linux threat rules on startup (`rules_store.py`).
- **Auto-Triggered Alert Webhooks:** Correlated incidents automatically dispatch to Discord/Slack webhooks with deduplication (`webhook_store.py`).
- **Dashboard Login & RBAC:** PBKDF2-SHA256 + HS256 JWT authentication (`auth_store.py`), `admin` / `analyst` roles, `AuthGate.tsx` sign-in console, and `REQUIRE_DASHBOARD_AUTH` support.

## v2.2.0 (Current)
- **User Management & Password Change:** Admin user CRUD (`/api/v1/users`) and self-service password updates (`/api/v1/auth/password`) in SQLite + UI.
- **SOC Incident Triage Workflow:** Persistent `open` / `investigating` / `resolved` status and analyst notes (`/api/v1/incidents/{id}/triage`) + Triage modal.
- **Saved Investigation Searches:** Seeded and user-created quick queries (`/api/v1/searches`) with live log preview in the console.
- **Hardened Installer (`install.py`):** Added interactive Admin/Analyst password setup with re-enter confirmation, auto-generation fallback, and random `LOGSENTINEL_JWT_SECRET` saved to `.env`.

## v2.3.0 (Current)
- **Live Agent Health & Heartbeat Monitor:** `POST /api/v1/agents/heartbeat`, automatic `online`/`offline` status enrichment in `/api/v1/agents`, and **Agents** modal.
- **SOC Summary Report Export:** `GET /api/v1/reports/summary` (JSON & downloadable Markdown shift report) + **Report** button.
- **Detection Rule Tester & Enable/Disable Toggle:** `POST /api/v1/rules/test` regex tester, `PATCH /api/v1/rules/{rule_id}/toggle` pause/resume, and **Rules** modal.

## v2.4.0 (Current)
- **SOC Audit Log Trail:** Recorded security/admin events in SQLite (`audit_store.py`, `GET /api/v1/audit`) with an Admin **Audit** viewer.
- **Collector Heartbeat Sync:** Added periodic `send_heartbeat()` to `collectors/windows/agent.py` and `collectors/linux/agent.py`.
- **Threat Intel & IP Enrichment:** Added IP scope classification + malicious watchlist (`threat_intel.py`, `/api/v1/intel/*`) and **Intel** modal.

## v2.5.0 (Current)
- **MITRE ATT&CK Coverage Matrix:** `GET /api/v1/mitre/matrix` (`mitre_matrix.py`) mapping active rules and incident hits across tactics/techniques.
- **L-Shaped SOC Quick Menu (`^` + `<---`):** Compact bottom-right toggle expanding vertically for SOC tools (`Triage`, `Agents`, `Searches`, `Rules`, `Intel`, `MITRE`) and horizontally for admin/session actions (`Report`, `Audit`, `Account`, `Sign Out`) on a single tap.
- **Interactive UI Animations:** Added Framer Motion & CSS GPU-accelerated transitions (`120ms-240ms`, `prefers-reduced-motion`) across the Sign-In card, L-menu, modals, KPI counters, chart switches, facet dimming, action buttons, export toast, and slide-over Detail Inspector.

## v2.6.0 (Current)
- **MITRE Rule Mapping & Live Alerting:** Added `mitre_matrix.py` (`GET /api/v1/mitre/matrix`), automatic ATT&CK technique inference on custom rules (`rules_store.py`, `correlator.py`), MITRE selector & rule badges in the UI, and Live Tail `ERROR`/`FATAL` alert toasts.
- **Threat Intel ASN/Region & Collector Upgrades:** Added offline CIDR ASN/region enrichment (`lookup_asn_region` in `threat_intel.py`), `--journald`/`--unit` support in `collectors/linux/agent.py`, and `--event-ids` filtering + deduplication in `collectors/windows/agent.py`.
- **Keyboard Shortcuts, Persisted Layout & Theme Toggle:** Added `/` (focus query), `L` (toggle Live Tail), `Esc` (close inspector), `localStorage` persistence for sidebar/grid/chart/theme, and a Dark/Light theme toggle.

## v2.7.0 (Current)
- **Sigma Rule Import & Export:** Added zero-dependency `sigma_importer.py` (`POST /api/v1/rules/import-sigma`, `GET /api/v1/rules/export`) with MITRE ATT&CK tag mapping and full Rules/Sigma modal UI (`AuthGate.tsx`).
- **Incident Playbooks & Evidence Bundles:** Added MITRE-mapped SOC response playbooks (`playbook_store.py`, `GET /api/v1/playbooks`, `GET /api/v1/incidents/{id}/bundle`) with inline Playbook & Bundle download in the Triage modal.
- **Index Retention & Shift-Report Digests:** Added `retention.py` (`POST /api/v1/retention/run` dry-run/prune for `logs-*` indices) and `POST /api/v1/reports/digest` webhook summaries in the Admin Operations panel.
- **Threat Intel & ASN UI Upgrade:** Surfaced ASN, organization, region, and malicious watchlist badges directly in the **Intel** modal and **Log Detail Inspector**.

## v2.8.0 (Current)
- **Asset Inventory & Host Risk Scores:** Added `host_risk.py` (`GET /api/v1/hosts`) scoring hosts 0-100 across incidents, critical/error volume, malicious IP hits, and offline agent status, plus the **Host Risk Inventory** card in `App.tsx`.
- **Event Deduplication & Noise Suppression:** Added `dedup.py` (`GET /api/v1/events/dedup`) and the **Dedup: ON/OFF** toggle in the Log Stream table with `xN` repeat badges.
- **Metadata Backup & Restore:** Added `backup_store.py` (`GET /api/v1/admin/backup`, `POST /api/v1/admin/backup/restore`) with Export/Restore JSON buttons in Admin Operations.
- **Scheduled Retention & Digest Config:** Added `scheduler.py` (`GET/PUT /api/v1/admin/scheduler`, `POST /api/v1/admin/scheduler/run`) with Auto-Retain and Auto-Digest controls in Admin Operations.

## v2.9.0 (Current)
- **Alert Suppression & Maintenance Windows:** Added `suppression_store.py` (`GET/POST/DELETE /api/v1/suppressions`) to silence noisy hosts, IPs, rules, or keywords, with inline **Silence** controls in Admin Operations.
- **Printable Incident HTML Report:** Added `report_html.py` (`GET /api/v1/reports/html`) generating a standalone printable SOC shift & incident report.
- **Live System Diagnostics & Metrics:** Added `GET /api/v1/admin/metrics` exposing uptime, SQLite DB size, WS clients, and resource counts.
- **Webhook Delivery Log:** Added `webhook_deliveries` tracking (`record_delivery`, `list_deliveries`, `GET /api/v1/webhooks/deliveries`) and cleaned up alert formatting.

## v3.0.0 (Released - 2026-12-18)
- Fixed `dispatch_alert` positional args in `api_send_digest` and `api_run_scheduler`.
- Wired `filter_suppressed_incidents` into `GET /api/v1/incidents` (`suppressed_count`).
- Added OpenSearch `healthcheck` and `service_healthy` in `docker-compose.yml`.
- Added GitHub Actions CI (`.github/workflows/ci.yml`).
- Added `backend/tests/test_v30_hardening.py` (51/51 tests passing with OpenSearch).

## v3.1.0 (Released - 2026-12-19)
- Added `is_job_due()` (`scheduler.py`) and FastAPI `lifespan` background scheduler loop (`ENABLE_SCHEDULER_LOOP`).
- Fixed `get_incidents(platform=...)` signature mismatch and bumped API version to `3.1.0`.
- Added CSV/JSON export helpers (`export_utils.py`) and `/api/v1/events/export` + `/api/v1/incidents/export`.
- Updated `App.tsx` with `suppressed_count` badge, one-click **Silence** button, and **CSV** / **Events CSV** export buttons.
- Added `backend/tests/test_v31_features.py` (53 total tests).

## v3.2.0 (Released - 2026-12-21)
- Added configurable `${LOGSENTINEL_PORT:-8080}:8080` in `docker-compose.yml` to avoid port `8080` clashes (e.g., Steam CEF).
- Added **Alerts: ON/OFF** browser notification toggle (`ls_alerts`) + live WebSocket incident auto-refresh in `App.tsx`.
- Added removable **Query Filter Chips** (`host:`, `ip:`, `severity:`, `level:`, `service:`, `platform:`) below the search bar.
- Added **Copy cURL** and **Filter Host** pivot buttons in the Log Detail Inspector.
- Added `backend/tests/test_v32_features.py` (55 total tests).

## v3.3.0 (Released - 2026-12-22) - Stage 3 Batch 1
- Added zero-dependency sliding-window API rate limiter (`rate_limiter.py`) + middleware (`RATE_LIMIT_PER_MIN`, `X-RateLimit-*`).
- Added agent credential rotation (`rotate_agent_key`) and revocation (`revoke_agent`, `revoked` column) in `agent_store.py` + admin endpoints.
- Added production TLS reverse proxy config (`deploy/Caddyfile`) and `docs/DEPLOYMENT.md`.
- Added `backend/tests/test_v33_security.py` (58 total tests).

## v3.4.0 (Released - 2026-12-22) - Stage 3 Batch 2
- Added dual-mode `EventQueue` (`event_queue.py`): Valkey/Redis Streams (`XADD`/`XREADGROUP`) with automatic in-memory fallback.
- Added standalone async consumer worker (`backend/app/worker.py`) using `bulk_index_events`.
- Added optional `docker-compose.valkey.yml` override (`valkey/valkey:8-alpine` + `worker`).
- Added `backend/tests/test_v34_queue.py` (60 total tests).

## v3.5.0 (Released - 2026-12-22) - Stage 3 Batch 3
- Added dual-mode PostgreSQL/SQLite metadata adapter (`db_adapter.py`) + `docker-compose.postgres.yml`.
- Added zero-dependency Linux `auditd` parser (`auditd_parser.py`).
- Added throughput/latency benchmark script (`scripts/benchmark.py`).
- Added `backend/tests/test_v35_batch3.py` (63 total tests).

## v3.6.0 (Released - 2026-12-23) - Stage 3 Batch 4
- Added zero-cost local SOC investigation assistant (`investigation_assistant.py`) reusing `playbook_store.py` + `POST /api/v1/assistant/explain`.
- Added SQLite multi-tenancy foundation (`tenant_store.py`) with `tenant_id` scoping helpers + `/api/v1/tenants` and `/api/v1/tenants/current`.
- Added `backend/tests/test_v36_batch4.py` (66 total tests).

## v3.7.0 (Released - 2026-12-23) - Polish Release
- Added **Explain Incident** button + inline SOC Assistant card in the React Log Detail Inspector (`App.tsx`).
- Refreshed `README.md` to `v3.7.0` with `LOGSENTINEL_PORT=8088`, optional Valkey/Postgres overrides, `DEPLOYMENT.md` link, and real benchmark numbers.

## v3.8.0 (Released - 2026-12-23)
- Wired live Linux `auditd` ingestion endpoint (`POST /api/v1/logs/auditd`) into FastAPI + OpenSearch.
- Added Tenant Management UI inside Admin Operations (`AuthGate.tsx`).
- Added `docs/INTERVIEW_GUIDE.md` with architecture, trade-offs, Q&As, and real laptop benchmark numbers.
- Added `backend/tests/test_v38_features.py` (68 total tests).

## v3.9.0 (Released - 2026-12-24)
- Added safe multi-stage attack simulation demo script (`scripts/simulate_attack.py`).
- Added optional `USE_EVENT_QUEUE=true` mode to `POST /api/v1/events/ingest` routing through `EventQueue` / Valkey Streams.
- Added `backend/tests/test_v39_features.py` (70 total tests).

## v4.0.0 (Released - 2026-12-26) - Flagship Open-Source Release
- Added inline `explainErr` error feedback and **Could this be normal?** (`false_positive_checks`) section in the Inspector card (`App.tsx`).
- Added live **API Online / Offline** health pill next to Live Tail (`App.tsx`).
- Refreshed `README.md` to `v4.0.0` with architecture diagram, 5-second demo (`simulate_attack.py`), docs links, and verified benchmarks.
- Added `backend/tests/test_v40_release.py` (71 total tests).
