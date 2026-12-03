# LogSentinel — Project Progress

## Completed (v1.0.0 — CLI & Core Engine)
- [x] Modular parsers (auth.log, Nginx, JSON, generic), anomaly detector, custom JSON rules, CLI

## Completed (v1.2.0 — SIEM Platform)
- [x] OpenSearch cluster + Normalized Common Event Schema (`logs-windows-*`, `logs-linux-*`, `logs-system-*`)
- [x] FastAPI SIEM API (`/health`, `/logs/upload`, `/events/ingest`, `/events`, `/analytics/summary`, `/incidents`, `/agents/register`, `/agents`, `/rules`)
- [x] Attack Correlation Engine with MITRE ATT&CK technique mapping (`T1110`, `T1078`, `T1548`, `T1595`)
- [x] Full-stack Docker Compose (`opensearch` + `backend`)

## Completed (v1.3.0 – v1.5.0 — Obsidian Slate 4-Zone UI, Smart Agents & Rules)
- [x] Windows Security/Sysmon enrichment (`4624`, `4625`, `4672`, `4688`, `4720`, Sysmon `1`/`3`) & `X-API-Key` auth
- [x] Auto-registering Windows & Linux collector agents with offline retry buffer
- [x] Persistent SQLite metadata volume (`meta-data:/app/data`) & custom browser rules evaluated in `/api/v1/incidents`
- [x] Obsidian Slate 4-Zone Console at http://127.0.0.1:8080:
  - Collapsible facet sidebar with color-coded Log Level bars & `↔` drag resizers
  - 50-bucket stacked timeline histogram, drag-to-zoom, Rate/Count toggle, Line/Donut switcher, annotations
  - Monospace log stream with 3px severity borders, amber search highlighting, Live Tail, JSON/CSV export
  - Slide-over syntax-highlighted JSON inspector with Copy JSON & Filter-by-Service/IP actions
- [x] 20/20 pytest tests passing

## Next Session
- [ ] Optional standalone React + TypeScript frontend (`frontend/`) or GitHub release notes