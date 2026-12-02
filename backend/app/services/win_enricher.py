import re
from backend.app.models.event import NormalizedEvent

WIN_EVENT_MAP = {
    4624: ("authentication", "login_success", "low"),
    4625: ("authentication", "login_failure", "medium"),
    4672: ("privilege", "special_privileges_assigned", "medium"),
    4688: ("process", "process_creation", "low"),
    4720: ("iam", "user_account_created", "high"),
    1: ("process", "sysmon_process_create", "low"),
    3: ("network", "sysmon_network_connect", "low"),
}

_USER_RE = re.compile(r"(?i)Account Name:\s*([A-Za-z0-9_.$-]+)")
_IP_RE = re.compile(r"(?i)(?:Source Network Address|SourceIp):\s*([0-9a-fA-F.:]+)")

def enrich_windows_event(ev: NormalizedEvent) -> NormalizedEvent:
    if ev.platform.lower() != "windows":
        return ev
    try:
        eid = int(ev.original_event_id) if ev.original_event_id is not None else None
    except (TypeError, ValueError):
        eid = None
    if eid in WIN_EVENT_MAP:
        cat, etype, sev = WIN_EVENT_MAP[eid]
        ev.event_category = cat
        ev.event_type = etype
        if ev.severity == "low":
            ev.severity = sev
    raw_text = ev.raw_event.get("Message", "") if isinstance(ev.raw_event, dict) else str(ev.raw_event or "")
    combined = f"{ev.message}\n{raw_text}"
    if not ev.username:
        m = _USER_RE.search(combined)
        if m and m.group(1) not in {"-", "SYSTEM"}:
            ev.username = m.group(1)
    if not ev.source_ip:
        m = _IP_RE.search(combined)
        if m and m.group(1) not in {"-", "::1"}:
            ev.source_ip = m.group(1)
    return ev