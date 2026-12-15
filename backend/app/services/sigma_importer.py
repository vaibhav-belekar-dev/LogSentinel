"""Zero-dependency Sigma YAML/JSON rule parser and exporter."""

from __future__ import annotations

import json
import re
from typing import Any

_SEV_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "low",
    "info": "low",
}

_TACTIC_MAP = {
    "reconnaissance": "Reconnaissance",
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def _strip_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == "'" and v[-1] == "'") or (v[0] == '"' and v[-1] == '"')):
        return v[1:-1]
    return v


def _extract_sigma_fields(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if not text:
        raise ValueError("Empty Sigma rule")
    if text.startswith("{"):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Invalid JSON Sigma rule")
        return data

    title = ""
    level = "high"
    tags: list[str] = []
    terms: list[str] = []
    section = ""
    in_tags = False
    in_detection = False

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0 and ":" in stripped:
            in_tags = False
            in_detection = False
            k, v = stripped.split(":", 1)
            k = k.strip().lower()
            v = _strip_quotes(v)
            if k == "title":
                title = v
            elif k == "level":
                level = v.lower()
            elif k == "tags":
                in_tags = True
            elif k == "detection":
                in_detection = True
            section = k
            continue

        if in_tags and stripped.startswith("- "):
            tags.append(_strip_quotes(stripped[2:]))
            continue

        if in_detection or section == "detection":
            if stripped.startswith("- "):
                val = _strip_quotes(stripped[2:])
                if val:
                    terms.append(val)
            elif ":" in stripped:
                dk, dv = stripped.split(":", 1)
                dk_low = dk.strip().lower()
                dv_clean = _strip_quotes(dv)
                if dk_low in ("condition", "timeframe"):
                    continue
                if dv_clean and not dv_clean.startswith("["):
                    terms.append(dv_clean)
                elif dv_clean.startswith("[") and dv_clean.endswith("]"):
                    for part in dv_clean[1:-1].split(","):
                        p = _strip_quotes(part)
                        if p:
                            terms.append(p)

    return {"title": title, "level": level, "tags": tags, "_terms": terms}


def parse_sigma_rule(raw_text: str) -> dict[str, Any]:
    data = _extract_sigma_fields(raw_text)
    title = str(data.get("title") or "").strip()
    if not title:
        raise ValueError("Sigma rule missing 'title'")
    sev = _SEV_MAP.get(str(data.get("level") or "high").lower(), "high")

    mitre_id = ""
    mitre_tactic = ""
    for tag in data.get("tags") or []:
        t = str(tag).strip().lower()
        m = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)", t)
        if m and not mitre_id:
            mitre_id = m.group(1).upper().split(".")[0]
        elif t.startswith("attack.") and not mitre_tactic:
            tac_key = t.split(".", 1)[1].replace("-", "_")
            if tac_key in _TACTIC_MAP:
                mitre_tactic = _TACTIC_MAP[tac_key]

    terms: list[str] = list(data.get("_terms") or [])
    if not terms and isinstance(data.get("detection"), dict):
        for k, v in data["detection"].items():
            if k in ("condition", "timeframe"):
                continue
            if isinstance(v, dict):
                for vv in v.values():
                    if isinstance(vv, list):
                        terms.extend(str(x) for x in vv if str(x).strip())
                    elif str(vv).strip():
                        terms.append(str(vv))
            elif isinstance(v, list):
                terms.extend(str(x) for x in v if str(x).strip())

    clean_terms = [t.strip() for t in terms if t.strip()]
    if not clean_terms:
        raise ValueError("Sigma rule missing detection selection terms")

    pattern = "(?i)(?:" + "|".join(re.escape(t) for t in clean_terms) + ")"
    re.compile(pattern)
    return {
        "title": title,
        "severity": sev,
        "pattern": pattern,
        "threshold": 1,
        "mitre_id": mitre_id,
        "mitre_tactic": mitre_tactic,
    }


def parse_sigma_bundle(raw_text: str) -> list[dict[str, Any]]:
    text = raw_text.strip()
    if text.startswith("["):
        items = json.loads(text)
        return [parse_sigma_rule(json.dumps(item)) for item in items]
    docs = [d.strip() for d in re.split(r"(?m)^---\s*$", text) if d.strip()]
    return [parse_sigma_rule(doc) for doc in docs]


def export_rules_yaml(rules: list[dict[str, Any]]) -> str:
    blocks = []
    for r in rules:
        tags = []
        if r.get("mitre_id"):
            tags.append(f"  - attack.{str(r['mitre_id']).lower()}")
        if r.get("mitre_tactic"):
            tags.append(f"  - attack.{str(r['mitre_tactic']).lower().replace(' ', '_')}")
        tag_block = "tags:\n" + "\n".join(tags) + "\n" if tags else ""
        blocks.append(
            f"title: {r.get('title', 'Custom Rule')}\n"
            f"id: {r.get('rule_id', '')}\n"
            f"level: {r.get('severity', 'high')}\n"
            f"{tag_block}"
            f"detection:\n"
            f"  selection:\n"
            f"    message|re: '{str(r.get('pattern', '')).replace(chr(39), '')}'\n"
            f"  condition: selection\n"
        )
    return "---\n".join(blocks)
