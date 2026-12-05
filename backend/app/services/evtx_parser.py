from __future__ import annotations

import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from Evtx.Evtx import Evtx
from backend.app.models.event import NormalizedEvent
from backend.app.services.win_enricher import enrich_windows_event

_LVL_MAP = {"1": "critical", "2": "high", "3": "medium", "4": "low", "0": "low"}


def parse_evtx_xml(xml_str: str, fallback_host: str = "windows-host") -> NormalizedEvent:
    root = ET.fromstring(xml_str)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    sys_el = root.find(f"{ns}System")

    def _txt(tag: str, default: str = "") -> str:
        el = sys_el.find(f"{ns}{tag}") if sys_el is not None else None
        return (el.text or default) if el is not None else default

    eid = _txt("EventID", "0")
    lvl = _LVL_MAP.get(_txt("Level", "4"), "low")
    host = _txt("Computer", fallback_host)
    channel = _txt("Channel", "Security")
    tc = sys_el.find(f"{ns}TimeCreated") if sys_el is not None else None
    ts = tc.attrib.get("SystemTime") if tc is not None else None

    data_items = []
    ev_data = root.find(f"{ns}EventData")
    if ev_data is not None:
        for d in ev_data.findall(f"{ns}Data"):
            name = d.attrib.get("Name", "")
            val = d.text or ""
            if val:
                data_items.append(f"{name}={val}" if name else val)

    msg = f"EventID {eid} ({channel}): " + (", ".join(data_items[:6]) if data_items else "Windows Event")
    ev = NormalizedEvent(
        timestamp=ts or NormalizedEvent().timestamp,
        agent_id="evtx-upload",
        hostname=host,
        platform="windows",
        severity=lvl,
        source=f"windows_{channel.lower()}",
        original_event_id=int(eid) if eid.isdigit() else eid,
        message=msg[:240],
        raw_event={"xml": xml_str[:2000]},
    )
    return enrich_windows_event(ev)


def parse_evtx_bytes(data: bytes, fallback_host: str = "windows-host", max_records: int = 500) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    try:
        with Evtx(str(tmp_path)) as log:
            for rec in log.records():
                events.append(parse_evtx_xml(rec.xml(), fallback_host=fallback_host))
                if len(events) >= max_records:
                    break
    finally:
        tmp_path.unlink(missing_ok=True)
    return events