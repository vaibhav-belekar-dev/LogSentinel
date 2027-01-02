# Changelog

All notable releases of **LogSentinel SIEM**.

## v4.9.0 (2027-01-02)
- Fixed clipped MITRE ATT&CK pills on long **Custom Detection Rule** titles in `frontend/src/App.tsx` (now `flexShrink: 0` with hover tooltip).
- Added `CHANGELOG.md` and `backend/tests/test_v49_changelog.py`.

## v4.8.0 (2026-12-31)
- Added instant color-coded **Upload Findings** banner below the header displaying severity, rule title, MITRE ATT&CK badge, and count after log uploads.

## v4.7.0 (2026-12-31)
- Added optional `mitre_id` field on `Finding` (`src/logsentinel/models.py`) and `MITRE_MAP` across all detector rules (`src/logsentinel/detector.py`).
- Exposed `mitre_id` in `POST /api/v1/logs/upload` responses (verified live on Windows & Linux attack sample packs).

## v4.6.0 (2026-12-30)
- Added 6 high-signal detection signatures in `src/logsentinel/detector.py`: `CREDENTIAL_FILE_ACCESS`, `REVERSE_SHELL_INDICATOR`, `CRON_PERSISTENCE`, `ENCODED_POWERSHELL`, `CREDENTIAL_DUMPING`, `WIN_FAILED_LOGON`.

## v4.5.0 (2026-12-30)
- Wired **Paste auditd** drawer (`POST /api/v1/logs/auditd`) and **Dedup Check** button (`GET /api/v1/events/dedup`) for full API UI coverage.

## v4.4.0 (2026-12-30)
- Added `samples/attack_linux_ssh_privesc.log` and `samples/attack_windows_kerb_ps.log` (RFC 5737 `198.51.100.42`) and `backend/tests/test_v44_samples.py`.

## v4.3.1 (2026-12-28)
- Added 1-click green **Shift Report** button in header wired to `GET /api/v1/reports/html` (printable HTML report export).

## v4.3.0 (2026-12-28)
- Added admin-protected `POST /api/v1/demo/simulate-attack` endpoint + red **Simulate Attack** button.
- Added **History** toggle and delivery status list in **Alert Webhooks** (`GET /api/v1/webhooks/deliveries`).
- Added live GitHub Actions CI status badge to `README.md`.

## v4.2.0 (2026-12-27)
- Added `redis>=5.0` and `psycopg[binary]>=3.1` to `backend/requirements.txt`.
- Enabled `USE_EVENT_QUEUE=true` in `docker-compose.valkey.yml` and fixed `get_queue()` lazy init in `backend/app/services/event_queue.py`.
- Verified live end-to-end **FastAPI -> Valkey Streams (`XLEN=4`) -> Worker (`backend=valkey`)** and **PostgreSQL 16.16** connection.
- Embedded `docs/screenshots/explain-incident.png` in `README.md`.

## v4.1.0 (2026-12-27)
- Added one-click **Rotate Key** and **Revoke** buttons, **REVOKED** badge, and inline feedback banner in **Registered Agents**.
- Embedded `docs/screenshots/console-inspector.png` in `README.md`.

## v4.0.0 (2026-12-26)
- Flagship release: **API Online / Offline** health pill, **Could this be normal?** (`false_positive_checks`) section, inline error banner on **Explain Incident**, refreshed `README.md` & `PROGRESS.md`.
