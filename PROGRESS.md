# LogSentinel — Project Progress

## Completed (v1.0.0 — CLI & Core Engine)
- [x] Modular parsers (auth.log, Nginx, JSON, generic), anomaly detector, custom JSON rules, CLI, 12/12 tests

## Completed (v1.1.0 — SIEM Platform)
- [x] OpenSearch single-node cluster & Normalized Common Event Schema (backend/app/models/event.py)
- [x] FastAPI SIEM API: /api/v1/health, /logs/upload, /events/ingest, /events, /analytics/summary
- [x] Kibana-style Web Console at http://127.0.0.1:8080 (upload, search, filters, top IPs, inspector)
- [x] Cross-platform Python collectors: collectors/windows/agent.py & collectors/linux/agent.py
- [x] Full-stack Docker Compose (opensearch + backend)

## Next (v1.2.0 — Correlation & React UI)
- [ ] Attack Correlation Engine (connect failed logins -> success -> privilege escalation -> process exec)
- [ ] Agent registration & API key auth (/api/v1/agents/register)