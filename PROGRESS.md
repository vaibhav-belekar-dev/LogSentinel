# LogSentinel — Project Progress

## Completed (v1.0.0 — CLI & Core Engine)
- [x] Modular parsers (auth.log, Nginx, JSON, generic), anomaly detector, custom JSON rules, CLI

## Completed (v1.2.0 — SIEM Platform)
- [x] OpenSearch cluster + Normalized Common Event Schema (`logs-windows-*`, `logs-linux-*`, `logs-system-*`)
- [x] FastAPI SIEM API (`/health`, `/logs/upload`, `/events/ingest`, `/events`, `/analytics/summary`, `/incidents`, `/agents/register`, `/agents`)
- [x] Attack Correlation Engine with MITRE ATT&CK technique mapping (`T1110`, `T1078`, `T1548`, `T1595`)
- [x] Interactive Web Console at http://127.0.0.1:8080 (upload, search, click-to-filter severity/IP, slide-over Event & Incident Inspector)
- [x] Cross-platform Python collectors (`collectors/windows/agent.py`, `collectors/linux/agent.py`)
- [x] Full-stack Docker Compose (`opensearch` + `backend`), 16/16 pytest tests passing

## Next Session (v1.3.0)
- [ ] Windows EVTX / Sysmon event parser & automated collector authentication
- [ ] React + TypeScript frontend & timeline histogram chart