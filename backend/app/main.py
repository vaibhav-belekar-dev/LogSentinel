from datetime import datetime, timezone
import httpx
from pathlib import Path
from backend.app.services.incident_store import get_triage_map, set_incident_triage
from backend.app.services.saved_search_store import create_saved_search, delete_saved_search, list_saved_searches, seed_default_searches
from backend.app.services.report_builder import build_soc_report
from backend.app.services.audit_store import list_audit_logs, record_audit
from backend.app.services.threat_intel import add_threat_ip, classify_ip, delete_threat_ip, list_threat_ips, seed_default_threat_ips
from backend.app.services.auth_store import authenticate_user, create_access_token, decode_access_token, seed_default_users, change_password, delete_user, create_user, list_users
from fastapi import FastAPI, File, Form, UploadFile, Depends, Header, HTTPException
from fastapi.responses import PlainTextResponse,  FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from backend.app.models.event import IngestBatch, NormalizedEvent
from pydantic import BaseModel
from fastapi import Request
from fastapi.responses import JSONResponse
from backend.app.services.rate_limiter import SlidingWindowRateLimiter
from backend.app.services.event_queue import get_queue
from backend.app.services.agent_store import enrich_agent_status, update_agent_heartbeat, list_agents, register_agent, revoke_agent, rotate_agent_key
import os
from fastapi import Header, HTTPException, WebSocket, WebSocketDisconnect
from backend.app.services.ws_manager import ws_manager
from backend.app.services.agent_store import verify_api_key
from backend.app.services.rules_store import test_rule_pattern,  toggle_rule,  add_rule, delete_rule, list_rules, seed_default_rules
from backend.app.services.webhook_store import add_webhook, delete_webhook, dispatch_alert, list_webhooks, notify_incidents
from backend.app.services.correlator import correlate_events
from backend.app.services.mitre_matrix import build_mitre_matrix
from backend.app.services.sigma_importer import export_rules_yaml, parse_sigma_bundle
from backend.app.services.playbook_store import PLAYBOOKS, build_evidence_bundle, get_playbook
from backend.app.services.investigation_assistant import explain_incident
from backend.app.services.tenant_store import create_tenant, list_tenants, resolve_tenant_id
from backend.app.services.retention import apply_retention
from backend.app.services.host_risk import build_host_risk_inventory
from backend.app.services.dedup import deduplicate_events
from backend.app.services.backup_store import export_metadata_backup, restore_metadata_backup
from contextlib import asynccontextmanager
import asyncio as _asyncio
from backend.app.services.scheduler import get_scheduler_config, is_job_due, mark_job_run, update_scheduler_config
from backend.app.services.export_utils import events_to_csv, incidents_to_csv
from backend.app.services.suppression_store import add_suppression, delete_suppression, filter_suppressed_incidents, list_suppressions
from backend.app.services.report_html import build_html_report
from backend.app.services.webhook_store import list_deliveries
import time as _time
_START_TS = _time.time()
from backend.app.services.evtx_parser import parse_evtx_bytes
from backend.app.services.auditd_parser import parse_auditd_line
from backend.app.services.win_enricher import enrich_windows_event
from backend.app.services.opensearch_client import OPENSEARCH_URL, analytics_summary, bulk_index_events, search_events, timeline_histogram
from logsentinel.detector import analyze_events
from logsentinel.parsers import parse_line

async def _scheduler_loop() -> None:
    while True:
        await _asyncio.sleep(300)
        try:
            cfg = get_scheduler_config()
            if is_job_due('retention', cfg):
                await apply_retention(keep_days=cfg['keep_days'])
                mark_job_run('retention')
            if is_job_due('digest', cfg):
                evs = await search_events(limit=500)
                inc, _ = filter_suppressed_incidents(correlate_events(evs, custom_rules=list_rules()))
                summary = f'Scheduled digest: {len(evs)} events, {len(inc)} active incidents.'
                for wh in list_webhooks():
                    await dispatch_alert(wh['url'], 'LogSentinel Shift Digest', 'info', summary)
                mark_job_run('digest')
        except Exception:
            pass

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    task = None
    if os.getenv('ENABLE_SCHEDULER_LOOP', 'true').lower() == 'true':
        task = _asyncio.create_task(_scheduler_loop())
    try:
        yield
    finally:
        if task:
            task.cancel()

app = FastAPI(title="LogSentinel SIEM API", version="3.1.0", lifespan=_lifespan)
seed_default_rules()
seed_default_users()
seed_default_searches()
seed_default_threat_ips()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_RATE_LIMITER = SlidingWindowRateLimiter(int(os.getenv('RATE_LIMIT_PER_MIN', '120')))

@app.middleware('http')
async def _rate_limit_mw(request: Request, call_next):
    path = request.url.path
    if path.startswith('/api/') and path != '/api/v1/health':
        lim = int(os.getenv('RATE_LIMIT_PER_MIN', '120'))
        _RATE_LIMITER.limit = max(0, lim)
        client_ip = request.client.host if request.client else 'unknown'
        ok, rem = _RATE_LIMITER.check(client_ip)
        if not ok:
            return JSONResponse({'detail': 'Rate limit exceeded'}, status_code=429, headers={'X-RateLimit-Limit': str(lim), 'X-RateLimit-Remaining': '0'})
        resp = await call_next(request)
        if lim > 0:
            resp.headers['X-RateLimit-Limit'] = str(lim)
            resp.headers['X-RateLimit-Remaining'] = str(rem)
        return resp
    return await call_next(request)


def _sev(lvl: str) -> str:
    return {"CRITICAL": "critical", "ERROR": "high", "WARN": "medium"}.get(lvl.upper(), "low")


def auth_required() -> bool:
    return os.getenv("REQUIRE_DASHBOARD_AUTH", "false").lower() == "true"


def get_current_user(authorization: str | None = Header(default=None)) -> dict:
    if not auth_required():
        return {"username": "local", "role": "admin"}
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    user = decode_access_token(token)
    if not user or not user.get("username"):
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user




@app.post("/api/v1/incidents/{incident_id}/triage")
async def api_triage_incident(incident_id: str, payload: dict, user: dict = Depends(get_current_user)) -> dict:
    try:
        triage = set_incident_triage(
            incident_id=incident_id,
            status=str(payload.get("status", "open")),
            note=str(payload.get("note", "")),
            updated_by=str(user.get("username", "analyst")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(str(user.get("username", "analyst")), "incident_triaged", incident_id, f"status={triage['status']}")
    return {"triage": triage}



@app.get("/api/v1/searches")
async def api_list_searches(_: dict = Depends(get_current_user)) -> dict:
    return {"searches": list_saved_searches()}


@app.post("/api/v1/searches")
async def api_create_search(payload: dict, user: dict = Depends(get_current_user)) -> dict:
    try:
        item = create_saved_search(
            name=str(payload.get("name", "")),
            query=str(payload.get("query", "")),
            platform=str(payload.get("platform", "all")),
            created_by=str(user.get("username", "analyst")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"search": item}


@app.delete("/api/v1/searches/{search_id}")
async def api_delete_search(search_id: int, _: dict = Depends(get_current_user)) -> dict:
    if not delete_saved_search(search_id):
        raise HTTPException(status_code=404, detail="Saved search not found")
    return {"deleted": search_id}



@app.post("/api/v1/agents/heartbeat")
async def api_agent_heartbeat(payload: dict) -> dict:
    host = str(payload.get("host") or payload.get("hostname") or "").strip()
    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    platform = str(payload.get("platform", "linux")).strip().lower()
    agent = update_agent_heartbeat(host=host, platform=platform)
    return {"status": "ok", "agent": agent}



@app.get("/api/v1/reports/summary")
async def api_soc_report(
    platform: str = "all",
    format: str = "json",
    _: dict = Depends(get_current_user),
):
    try:
        summary = await analytics_summary(platform=platform)
    except Exception:
        summary = {"total": 0}
    try:
        inc_res = await get_incidents(platform=platform)
        incidents = inc_res.get("incidents", [])
    except Exception:
        incidents = []
    agents = [enrich_agent_status(a) for a in list_agents()]
    report = build_soc_report(summary=summary, incidents=incidents, agents=agents, platform=platform)
    if format.lower() == "markdown":
        return PlainTextResponse(
            report["markdown"],
            media_type="text/markdown",
            headers={"Content-Disposition": "attachment; filename=logsentinel-soc-report.md"},
        )
    return report



@app.post("/api/v1/rules/test")
async def api_test_rule(payload: dict, _: dict = Depends(get_current_user)) -> dict:
    pattern = str(payload.get("pattern", ""))
    lines = payload.get("sample_lines") or []
    if isinstance(lines, str):
        lines = lines.splitlines()
    try:
        return test_rule_pattern(pattern, [str(x) for x in lines])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.patch("/api/v1/rules/{rule_id}/toggle")
async def api_toggle_rule(rule_id: str, payload: dict, admin: dict = Depends(require_admin)) -> dict:
    enabled = bool(payload.get("enabled", True))
    updated = toggle_rule(rule_id, enabled)
    if not updated:
        raise HTTPException(status_code=404, detail="Rule not found")
    record_audit(admin["username"], "rule_toggled", rule_id, f"enabled={enabled}")
    return {"rule": updated}



@app.get("/api/v1/audit")
async def api_list_audit(limit: int = 100, _: dict = Depends(require_admin)) -> dict:
    return {"logs": list_audit_logs(limit=limit)}



@app.get("/api/v1/intel/lookup")
async def api_intel_lookup(ip: str, _: dict = Depends(get_current_user)) -> dict:
    return classify_ip(ip)


@app.get("/api/v1/intel/ips")
async def api_list_intel_ips(_: dict = Depends(get_current_user)) -> dict:
    return {"ips": list_threat_ips()}


@app.post("/api/v1/intel/ips")
async def api_add_intel_ip(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    try:
        item = add_threat_ip(
            ip=str(payload.get("ip", "")),
            label=str(payload.get("label", "")),
            severity=str(payload.get("severity", "HIGH")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(admin["username"], "threat_ip_added", item["ip"], item["label"])
    return {"item": item}


@app.delete("/api/v1/intel/ips/{ip}")
async def api_delete_intel_ip(ip: str, admin: dict = Depends(require_admin)) -> dict:
    if not delete_threat_ip(ip):
        raise HTTPException(status_code=404, detail="IP not found in watchlist")
    record_audit(admin["username"], "threat_ip_deleted", ip)
    return {"deleted": ip}

@app.post("/api/v1/auth/login")
async def login(payload: dict) -> dict:
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    user = authenticate_user(username, password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(user["username"], user["role"])
    record_audit(user["username"], "login", "session", f"role={user['role']}")
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.get("/api/v1/auth/me")
async def auth_me(user: dict = Depends(get_current_user)) -> dict:
    return user

@app.post("/api/v1/auth/password")
async def auth_change_password(payload: dict, user: dict = Depends(get_current_user)) -> dict:
    current_pw = str(payload.get("current_password", ""))
    new_pw = str(payload.get("new_password", ""))
    if not authenticate_user(user["username"], current_pw):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    try:
        change_password(user["username"], new_pw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(user["username"], "password_changed", user["username"])
    return {"status": "password_updated"}


@app.get("/api/v1/users")
async def api_list_users(_: dict = Depends(require_admin)) -> dict:
    return {"users": list_users()}


@app.post("/api/v1/users")
async def api_create_user(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    try:
        created = create_user(
            str(payload.get("username", "")),
            str(payload.get("password", "")),
            str(payload.get("role", "analyst")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(admin["username"], "user_created", created["username"], f"role={created['role']}")
    return {"user": created}


@app.delete("/api/v1/users/{username}")
async def api_delete_user(username: str, admin: dict = Depends(require_admin)) -> dict:
    if username == admin.get("username"):
        raise HTTPException(status_code=400, detail="Cannot delete your own active account")
    try:
        deleted = delete_user(username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="User not found")
    record_audit(admin["username"], "user_deleted", username)
    return {"deleted": username}


@app.get("/api/v1/config")
async def get_config() -> dict:
    return {"default_mode": os.getenv("LOGSENTINEL_MODE", "all").lower(), "auth_required": auth_required()}

@app.get("/api/v1/health")
async def health() -> dict:
    status = "unreachable"
    try:
        async with httpx.AsyncClient(timeout=2.0) as c:
            r = await c.get(f"{OPENSEARCH_URL}/_cluster/health")
            if r.status_code == 200: status = r.json().get("status", "ok")
    except Exception: pass
    return {"status": "ok", "service": "logsentinel-backend", "opensearch": status}

@app.post("/api/v1/events/ingest")
async def ingest_events(batch: IngestBatch, x_api_key: str | None = Header(default=None)) -> dict:
    if os.getenv("REQUIRE_AGENT_KEY", "false").lower() == "true":
        if not x_api_key or not verify_api_key(x_api_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")
    enriched = [enrich_windows_event(ev) for ev in batch.events]
    if os.getenv('USE_EVENT_QUEUE', 'false').lower() == 'true':
        q_count = get_queue().enqueue([e.model_dump() for e in enriched])
        await ws_manager.broadcast_events([e.model_dump() for e in enriched])
        return {'queued': q_count, 'backend': get_queue().backend}
    n = await bulk_index_events(enriched)
    await ws_manager.broadcast_events([e.model_dump() for e in enriched])
    await notify_incidents(correlate_events([e.model_dump() for e in enriched], custom_rules=list_rules()))
    return {"indexed": n}

@app.post('/api/v1/logs/auditd')
async def api_ingest_auditd(payload: dict) -> dict:
    host = str(payload.get('hostname') or 'linux-host').strip()
    lines = payload.get('lines')
    if not lines:
        raw = str(payload.get('raw') or '')
        lines = [ln for ln in raw.splitlines() if ln.strip()]
    parsed = [ev for ln in (lines or []) if (ev := parse_auditd_line(str(ln), hostname=host))]
    if not parsed:
        return {'parsed': 0, 'indexed': 0, 'events': []}
    norm = [
        NormalizedEvent(
            timestamp=e['timestamp'],
            platform=e['platform'],
            hostname=e['hostname'],
            event_category=e['event_category'],
            event_type=e['event_type'],
            username=e.get('username') or None,
            source_ip=e.get('source_ip') or None,
            severity=e['severity'],
            source=e['source'],
            message=e['message'],
            raw_event={'line': e['raw_event']},
        )
        for e in parsed
    ]
    indexed = await bulk_index_events(norm)
    return {'parsed': len(parsed), 'indexed': indexed, 'events': parsed}

@app.post("/api/v1/logs/upload")
async def upload_logs(file: UploadFile = File(...), platform: str = Form("linux"), hostname: str = Form("uploaded-host")) -> dict:
    lines = [ln for ln in (await file.read()).decode("utf-8", errors="replace").splitlines() if ln.strip()]
    parsed = [parse_line(ln) for ln in lines]
    findings = analyze_events(parsed, threshold=5)
    norm = [
        NormalizedEvent(
            timestamp=(ev.timestamp.astimezone(timezone.utc) if ev.timestamp and ev.timestamp.tzinfo else (ev.timestamp.replace(tzinfo=timezone.utc) if ev.timestamp else datetime.now(timezone.utc))).isoformat(),
            hostname=hostname, platform=platform,
            event_category="authentication" if ev.source == "auth" else ("web" if ev.source == "nginx" else "application"),
            event_type=ev.source, username=ev.user, source_ip=ev.ip, severity=_sev(ev.level),
            source=ev.source, message=ev.message, raw_event=ev.raw,
        ) for ev in parsed
    ]
    n = await bulk_index_events(norm)
    await ws_manager.broadcast_events([e.model_dump() for e in norm])
    return {"filename": file.filename, "indexed": n, "findings": [{"rule_id": f.rule_id, "title": f.title, "severity": f.severity, "count": f.count, "mitre_id": f.mitre_id} for f in findings]}

@app.get("/api/v1/events")
async def get_events(q: str = "", platform: str = "", severity: str = "", source_ip: str = "", limit: int = 100) -> dict:
    items = await search_events(q=q, platform=platform, severity=severity, source_ip=source_ip, limit=limit)
    return {"count": len(items), "events": items}

@app.get("/api/v1/analytics/summary")
async def get_analytics_summary() -> dict:
    return await analytics_summary()
@app.get("/classic")
async def classic_dashboard():
    return FileResponse(Path(__file__).parent / "static" / "index.html")

@app.get('/api/v1/events/export')
async def api_export_events(fmt: str = 'csv', q: str = '', platform: str = '', severity: str = '', source_ip: str = '', limit: int = 500):
    evs = await search_events(q=q, platform=platform, severity=severity, source_ip=source_ip, limit=min(max(limit, 1), 5000))
    if fmt.lower() == 'json':
        return {'count': len(evs), 'events': evs}
    return PlainTextResponse(
        events_to_csv(evs),
        media_type='text/csv',
        headers={'Content-Disposition': 'attachment; filename=logsentinel-events.csv'},
    )

@app.get('/api/v1/incidents/export')
async def api_export_incidents(fmt: str = 'csv'):
    evs = await search_events(limit=500)
    raw_inc = correlate_events(evs, custom_rules=list_rules())
    inc, suppressed_count = filter_suppressed_incidents(raw_inc)
    if fmt.lower() == 'json':
        return {'count': len(inc), 'suppressed_count': suppressed_count, 'incidents': inc}
    return PlainTextResponse(
        incidents_to_csv(inc),
        media_type='text/csv',
        headers={'Content-Disposition': 'attachment; filename=logsentinel-incidents.csv'},
    )


@app.get("/api/v1/incidents")
async def get_incidents(platform: str | None = None) -> dict:
    evs = await search_events(platform=platform, limit=500) if platform else await search_events(limit=500)
    raw_inc = correlate_events(evs, custom_rules=list_rules())
    inc, suppressed_count = filter_suppressed_incidents(raw_inc)
    return {"count": len(inc), "suppressed_count": suppressed_count, "incidents": inc}


@app.post('/api/v1/assistant/explain')
async def api_assistant_explain(payload: dict) -> dict:
    if payload.get('incident_id') and not payload.get('title'):
        inc_res = await get_incidents()
        found = next((x for x in inc_res.get('incidents', []) if x.get('incident_id') == payload['incident_id']), None)
        if not found:
            raise HTTPException(status_code=404, detail='Incident not found')
        return explain_incident(found)
    return explain_incident(payload)

@app.get('/api/v1/tenants')
async def api_list_tenants(admin: dict = Depends(require_admin)) -> dict:
    items = list_tenants()
    return {'count': len(items), 'tenants': items}

@app.post('/api/v1/tenants')
async def api_create_tenant(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    name = str(payload.get('name') or '').strip()
    if not name:
        raise HTTPException(status_code=400, detail='Tenant name is required')
    created = create_tenant(name)
    record_audit(admin['username'], 'tenant_created', created['tenant_id'], name)
    return created

@app.get('/api/v1/tenants/current')
async def api_current_tenant(x_tenant_id: str | None = Header(default=None), x_tenant_key: str | None = Header(default=None)) -> dict:
    return {'tenant_id': resolve_tenant_id(x_tenant_id, x_tenant_key)}

@app.get("/api/v1/playbooks")
async def api_get_playbooks(mitre_id: str = "") -> dict:
    if mitre_id.strip():
        return {"playbook": get_playbook(mitre_id)}
    return {"playbooks": list(PLAYBOOKS.values())}


@app.get("/api/v1/incidents/{incident_id}/bundle")
async def api_incident_bundle(incident_id: str):
    import json as _json
    try:
        evs = await search_events(limit=500)
    except Exception:
        evs = []
    inc_list = correlate_events(evs, custom_rules=list_rules())
    inc = next((i for i in inc_list if i.get("incident_id") == incident_id), None)
    if not inc:
        inc = {"incident_id": incident_id, "title": incident_id, "severity": "high", "stages": [], "mitre": [], "event_count": 0}
    triage = get_triage_map().get(incident_id)
    bundle = build_evidence_bundle(inc, triage, evs[:100], list_threat_ips())
    return PlainTextResponse(
        _json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=incident-{incident_id}-bundle.json"},
    )


@app.post("/api/v1/retention/run")
async def api_run_retention(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    keep_days = int(payload.get("keep_days", 30))
    dry_run = bool(payload.get("dry_run", True))
    try:
        res = await apply_retention(keep_days=keep_days, dry_run=dry_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        res = {"keep_days": keep_days, "dry_run": dry_run, "expired": [], "deleted": [], "note": "OpenSearch unreachable"}
    record_audit(admin["username"], "retention_run", f"keep_days={keep_days}", f"dry_run={dry_run}, deleted={len(res.get('deleted', []))}")
    return res


@app.post("/api/v1/reports/digest")
async def api_send_digest(admin: dict = Depends(require_admin)) -> dict:
    try:
        evs = await search_events(limit=500)
    except Exception:
        evs = []
    inc = correlate_events(evs, custom_rules=list_rules())
    webhooks = list_webhooks()
    sent = 0
    summary_text = (
        f"LogSentinel Shift Digest: {len(evs)} events analyzed | "
        f"{len(inc)} correlated incidents | {len(list_agents())} registered agents"
    )
    for wh in webhooks:
        try:
            await dispatch_alert(wh["url"], "LogSentinel Shift Digest", "info", summary_text)
            sent += 1
        except Exception:
            pass
    record_audit(admin["username"], "digest_sent", f"{sent}/{len(webhooks)}_webhooks", summary_text)
    return {"sent": sent, "configured": len(webhooks), "summary": summary_text}


@app.get("/api/v1/admin/backup")
async def api_export_backup(admin: dict = Depends(require_admin)):
    import json as _json
    bundle = export_metadata_backup()
    record_audit(admin["username"], "backup_exported", "metadata", f"rules={len(bundle['rules'])}")
    return PlainTextResponse(
        _json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=logsentinel-backup.json"},
    )


@app.post("/api/v1/admin/backup/restore")
async def api_restore_backup(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid backup JSON")
    counts = restore_metadata_backup(payload, restored_by=admin["username"])
    record_audit(admin["username"], "backup_restored", "metadata", str(counts))
    return {"restored": counts}


@app.get("/api/v1/admin/scheduler")
async def api_get_scheduler(_: dict = Depends(require_admin)) -> dict:
    return {"config": get_scheduler_config()}


@app.put("/api/v1/admin/scheduler")
async def api_update_scheduler(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    cfg = update_scheduler_config(payload)
    record_audit(admin["username"], "scheduler_updated", "config", f"ret={cfg['retention_enabled']} dig={cfg['digest_enabled']}")
    return {"config": cfg}


@app.post("/api/v1/admin/scheduler/run")
async def api_run_scheduler(admin: dict = Depends(require_admin)) -> dict:
    cfg = get_scheduler_config()
    results: dict = {}
    if cfg["retention_enabled"]:
        try:
            results["retention"] = await apply_retention(keep_days=cfg["keep_days"], dry_run=False)
        except Exception:
            results["retention"] = {"deleted": [], "note": "OpenSearch unreachable"}
        mark_job_run("retention")
    if cfg["digest_enabled"]:
        try:
            evs = await search_events(limit=500)
        except Exception:
            evs = []
        inc = correlate_events(evs, custom_rules=list_rules())
        summary = f"LogSentinel Scheduled Digest: {len(evs)} events | {len(inc)} incidents | {len(list_agents())} agents"
        sent = 0
        for wh in list_webhooks():
            try:
                await dispatch_alert(wh["url"], "LogSentinel Shift Digest", "info", summary)
                sent += 1
            except Exception:
                pass
        results["digest"] = {"sent": sent, "summary": summary}
        mark_job_run("digest")
    record_audit(admin["username"], "scheduler_run", "manual", str(list(results.keys())))
    return {"ran": list(results.keys()), "results": results, "config": get_scheduler_config()}


@app.get("/api/v1/suppressions")
async def api_list_suppressions(_: dict = Depends(get_current_user)) -> dict:
    items = list_suppressions()
    return {"count": len(items), "suppressions": items}


@app.post("/api/v1/suppressions")
async def api_add_suppression(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    try:
        item = add_suppression(
            scope=str(payload.get("scope", "keyword")),
            value=str(payload.get("value", "")),
            reason=str(payload.get("reason", "")),
            expires_at=str(payload.get("expires_at", "")),
            created_by=admin["username"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(admin["username"], "suppression_added", item["suppression_id"], f"{item['scope']}={item['value']}")
    return item


@app.delete("/api/v1/suppressions/{suppression_id}")
async def api_delete_suppression(suppression_id: str, admin: dict = Depends(require_admin)) -> dict:
    ok = delete_suppression(suppression_id)
    record_audit(admin["username"], "suppression_deleted", suppression_id, f"deleted={ok}")
    return {"deleted": ok}


@app.get("/api/v1/reports/html")
async def api_html_report():
    try:
        evs = await search_events(limit=500)
    except Exception:
        evs = []
    raw_inc = correlate_events(evs, custom_rules=list_rules())
    inc, _ = filter_suppressed_incidents(raw_inc)
    agents = list_agents()
    hosts = build_host_risk_inventory(evs, inc, agents, list_threat_ips())
    html_doc = build_html_report(evs, inc, hosts, agents)
    return PlainTextResponse(
        html_doc,
        media_type="text/html",
        headers={"Content-Disposition": "attachment; filename=logsentinel-soc-report.html"},
    )


@app.get("/api/v1/admin/metrics")
async def api_admin_metrics(_: dict = Depends(require_admin)) -> dict:
    db_file = Path(os.getenv("META_DB_PATH", "logsentinel_meta.db"))
    db_bytes = db_file.stat().st_size if db_file.exists() else 0
    return {
        "uptime_sec": round(_time.time() - _START_TS, 1),
        "meta_db_kb": round(db_bytes / 1024.0, 1),
        "rules_count": len(list_rules()),
        "agents_count": len(list_agents()),
        "webhooks_count": len(list_webhooks()),
        "suppressions_count": len(list_suppressions()),
        "threat_ips_count": len(list_threat_ips()),
        "ws_clients": len(getattr(ws_manager, "active", [])),
    }


@app.get("/api/v1/webhooks/deliveries")
async def api_webhook_deliveries(limit: int = 50, _: dict = Depends(require_admin)) -> dict:
    items = list_deliveries(limit=limit)
    return {"count": len(items), "deliveries": items}


@app.get("/api/v1/mitre/matrix")
async def api_mitre_matrix() -> dict:
    try:
        evs = await search_events(limit=500)
    except Exception:
        evs = []
    rules = list_rules()
    inc = correlate_events(evs, custom_rules=rules)
    return build_mitre_matrix(rules, inc)

class AgentRegister(BaseModel):
    hostname: str
    platform: str = "linux"

@app.post("/api/v1/agents/register")
async def api_register_agent(req: AgentRegister) -> dict:
    return register_agent(req.hostname, req.platform)

@app.post('/api/v1/agents/{agent_id}/rotate-key')
async def api_rotate_agent_key(agent_id: str, admin: dict = Depends(require_admin)) -> dict:
    updated = rotate_agent_key(agent_id)
    if not updated:
        raise HTTPException(status_code=404, detail='Agent not found')
    record_audit(admin['username'], 'agent_key_rotated', agent_id, 'Rotated API key')
    return updated

@app.post('/api/v1/agents/{agent_id}/revoke')
async def api_revoke_agent(agent_id: str, admin: dict = Depends(require_admin)) -> dict:
    if not revoke_agent(agent_id):
        raise HTTPException(status_code=404, detail='Agent not found')
    record_audit(admin['username'], 'agent_revoked', agent_id, 'Revoked API key')
    return {'agent_id': agent_id, 'revoked': True}

@app.get("/api/v1/agents")
async def api_list_agents() -> dict:
    items = list_agents()
    return {"count": len(items), "agents": items}


@app.get("/api/v1/hosts")
async def api_list_hosts() -> dict:
    try:
        evs = await search_events(limit=500)
    except Exception:
        evs = []
    inc = correlate_events(evs, custom_rules=list_rules())
    hosts = build_host_risk_inventory(evs, inc, list_agents(), list_threat_ips())
    return {"count": len(hosts), "hosts": hosts}


@app.get("/api/v1/events/dedup")
async def api_dedup_events(limit: int = 500) -> dict:
    try:
        evs = await search_events(limit=limit)
    except Exception:
        evs = []
    return deduplicate_events(evs)

@app.get("/api/v1/analytics/timeline")
async def get_timeline(interval: str = "1h") -> dict:
    return {"buckets": await timeline_histogram(interval)}

class RuleCreate(BaseModel):
    title: str
    severity: str = "high"
    pattern: str
    threshold: int = 1
    mitre_id: str = ""
    mitre_tactic: str = ""

@app.get("/api/v1/rules")
async def api_list_rules() -> dict:
    items = list_rules()
    return {"count": len(items), "rules": items}


@app.get("/api/v1/rules/export")
async def api_export_rules(fmt: str = "yaml"):
    items = list_rules()
    if fmt.lower() == "json":
        return {"count": len(items), "rules": items}
    return PlainTextResponse(
        export_rules_yaml(items),
        media_type="text/yaml",
        headers={"Content-Disposition": "attachment; filename=logsentinel-rules.yml"},
    )


@app.post("/api/v1/rules/import-sigma")
async def api_import_sigma(payload: dict, admin: dict = Depends(require_admin)) -> dict:
    raw = str(payload.get("content", "")).strip()
    try:
        parsed = parse_sigma_bundle(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Sigma rule: {exc}") from exc
    created = [
        add_rule(
            item["title"],
            item["severity"],
            item["pattern"],
            item["threshold"],
            item.get("mitre_id", ""),
            item.get("mitre_tactic", ""),
        )
        for item in parsed
    ]
    record_audit(admin["username"], "sigma_imported", f"{len(created)}_rules", created[0]["title"] if created else "")
    return {"imported": len(created), "rules": created}

@app.post("/api/v1/rules")
async def api_add_rule(req: RuleCreate, _: dict = Depends(require_admin)) -> dict:
    try:
        return add_rule(req.title, req.severity, req.pattern, req.threshold, req.mitre_id, req.mitre_tactic)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid rule: {exc}")

@app.delete("/api/v1/rules/{rule_id}")
async def api_delete_rule(rule_id: str, _: dict = Depends(require_admin)) -> dict:
    return {"deleted": delete_rule(rule_id)}
class WebhookCreate(BaseModel):
    name: str
    url: str
    min_severity: str = "high"

@app.get("/api/v1/webhooks")
async def api_list_webhooks() -> dict:
    items = list_webhooks()
    return {"count": len(items), "webhooks": items}

@app.post("/api/v1/webhooks")
async def api_add_webhook(req: WebhookCreate, _: dict = Depends(require_admin)) -> dict:
    return add_webhook(req.name, req.url, req.min_severity)

@app.delete("/api/v1/webhooks/{webhook_id}")
async def api_delete_webhook(webhook_id: str, _: dict = Depends(require_admin)) -> dict:
    return {"deleted": delete_webhook(webhook_id)}

@app.post("/api/v1/demo/simulate-attack")
async def api_demo_simulate_attack(admin: dict = Depends(require_admin)) -> dict:
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    samples = [
        {
            "timestamp": now_iso,
            "agent_id": "demo-simulator",
            "platform": "linux",
            "source": "auditd",
            "hostname": "prod-web-01",
            "event_category": "authentication",
            "event_type": "login_failure",
            "username": "root",
            "source_ip": "198.51.100.42",
            "severity": "high",
            "message": "sshd[9011]: Failed password for root from 198.51.100.42 port 51234 ssh2",
        },
        {
            "timestamp": now_iso,
            "agent_id": "demo-simulator",
            "platform": "linux",
            "source": "auditd",
            "hostname": "prod-web-01",
            "event_category": "privilege_escalation",
            "event_type": "sudo_exec",
            "username": "ubuntu",
            "source_ip": "198.51.100.42",
            "severity": "critical",
            "message": "sudo: ubuntu : COMMAND=/bin/cat /etc/shadow",
        },
        {
            "timestamp": now_iso,
            "agent_id": "demo-simulator",
            "platform": "windows",
            "source": "windows_security",
            "hostname": "WIN-DC01",
            "event_category": "authentication",
            "event_type": "login_failure",
            "username": "Administrator",
            "source_ip": "198.51.100.42",
            "severity": "medium",
            "original_event_id": 4625,
            "message": "An account failed to log on. Account Name: Administrator",
        },
    ]
    norm_objs = [NormalizedEvent(**raw) for raw in samples]
    if os.getenv("USE_EVENT_QUEUE", "false").lower() == "true":
        q = get_queue()
        q_count = q.enqueue([e.model_dump() for e in norm_objs])
        await ws_manager.broadcast_events([e.model_dump() for e in norm_objs])
        record_audit(admin["username"], "demo_attack_simulated", "prod-web-01", f"queued={q_count}")
        return {"queued": q_count, "backend": q.backend}
    n = await bulk_index_events(norm_objs)
    await ws_manager.broadcast_events([e.model_dump() for e in norm_objs])
    record_audit(admin["username"], "demo_attack_simulated", "prod-web-01", f"indexed={n}")
    return {"indexed": n}


@app.post("/api/v1/webhooks/test")
async def api_test_webhooks(_: dict = Depends(require_admin)) -> dict:
    hooks = list_webhooks()
    sent = 0
    for h in hooks:
        try:
            code = await dispatch_alert(h["url"], "Test Alert from LogSentinel SIEM", "high", "Webhook connection verified")
            if 200 <= code < 300:
                sent += 1
        except Exception:
            pass
    return {"configured": len(hooks), "sent": sent}
@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

for d in [Path("/app/react-dist"), Path("frontend/dist")]:
    if d.is_dir():
        app.mount("/", StaticFiles(directory=str(d), html=True), name="react-ui")
        break
