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
