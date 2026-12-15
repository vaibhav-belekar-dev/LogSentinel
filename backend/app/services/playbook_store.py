"""MITRE-mapped SOC response playbooks and incident evidence bundle builder."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "T1110": {
        "mitre_id": "T1110",
        "title": "Brute Force Response",
        "containment": ["Block offending source IP at firewall/WAF", "Temporarily lock or rate-limit targeted user account"],
        "investigation": ["Check successful logins (4624 / Accepted password) from same IP", "Review geolocation/ASN of source IP"],
        "remediation": ["Enforce MFA and key-based SSH", "Rotate compromised credentials"],
    },
    "T1078": {
        "mitre_id": "T1078",
        "title": "Valid Accounts Abuse",
        "containment": ["Revoke active sessions and OAuth/JWT tokens", "Disable or reset affected account"],
        "investigation": ["Audit recent logins, source IPs, and user-agent anomalies", "Check privilege changes after login"],
        "remediation": ["Enforce conditional access and MFA", "Audit service account rotation"],
    },
    "T1548": {
        "mitre_id": "T1548",
        "title": "Privilege Escalation Response",
        "containment": ["Isolate host from network if unauthorized root/admin shell", "Suspend sudo/admin privileges for user"],
        "investigation": ["Inspect sudoers, SUID binaries, and Windows Event 4672", "Trace parent process tree"],
        "remediation": ["Restore least-privilege RBAC", "Patch vulnerable setuid/service binaries"],
    },
    "T1595": {
        "mitre_id": "T1595",
        "title": "Active Scanning Mitigation",
        "containment": ["Rate-limit or block scanner IP/ASN", "Enable WAF bot/scanner rules"],
        "investigation": ["Check if any 200 OK responses followed 404/403 probes", "Inspect accessed sensitive paths (/.env, /admin)"],
        "remediation": ["Remove exposed debug/config endpoints", "Harden ingress ACLs"],
    },
    "T1059": {
        "mitre_id": "T1059",
        "title": "Suspicious Script / Command Execution",
        "containment": ["Quarantine endpoint and terminate child shell processes", "Block outbound C2 destinations"],
        "investigation": ["Decode Base64 PowerShell (-enc) or bash -i payloads", "Check persistence (cron, Scheduled Tasks)"],
        "remediation": ["Enable PowerShell ScriptBlock logging & Constrained Language Mode", "Re-image host if persistence confirmed"],
    },
    "T1003": {
        "mitre_id": "T1003",
        "title": "Credential Dumping Response",
        "containment": ["Isolate host immediately", "Force krbtgt/domain & local admin password reset"],
        "investigation": ["Check LSASS access, Mimikatz artifacts, or /etc/shadow reads", "Hunt for lateral movement (T1021)"],
        "remediation": ["Enable Credential Guard / PPL on LSASS", "Rotate all privileged secrets"],
    },
}

DEFAULT_PLAYBOOK: dict[str, Any] = {
    "mitre_id": "GENERAL",
    "title": "General SOC Triage Playbook",
    "containment": ["Verify scope of affected hosts/users", "Block confirmed malicious indicators"],
    "investigation": ["Correlate surrounding events +/- 15 minutes", "Enrich source IPs via Threat Intel"],
    "remediation": ["Document root cause in Triage notes", "Tune detection rule threshold if false positive"],
}


def get_playbook(mitre_id: str = "") -> dict[str, Any]:
    key = mitre_id.strip().upper().split(".")[0]
    return PLAYBOOKS.get(key, DEFAULT_PLAYBOOK)


def get_playbook_for_incident(incident: dict[str, Any]) -> dict[str, Any]:
    for tag in incident.get("mitre") or []:
        t = str(tag).upper()
        for tid in PLAYBOOKS:
            if tid in t:
                return PLAYBOOKS[tid]
    title = str(incident.get("title") or "").lower()
    if "brute" in title or "failed" in title:
        return PLAYBOOKS["T1110"]
    if "privilege" in title or "suid" in title:
        return PLAYBOOKS["T1548"]
    if "powershell" in title or "reverse shell" in title:
        return PLAYBOOKS["T1059"]
    return DEFAULT_PLAYBOOK


def build_evidence_bundle(
    incident: dict[str, Any],
    triage: dict[str, Any] | None,
    events: list[dict[str, Any]],
    threat_ips: list[dict[str, Any]],
) -> dict[str, Any]:
    playbook = get_playbook_for_incident(incident)
    ev_ips = {str(e.get("source_ip") or "") for e in events if e.get("source_ip")}
    matched_intel = [t for t in threat_ips if t.get("ip") in ev_ips]
    return {
        "bundle_version": "1.0",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "incident": incident,
        "triage": triage or {"status": "open", "note": ""},
        "playbook": playbook,
        "related_events_count": len(events),
        "related_events": events[:100],
        "matched_threat_intel": matched_intel,
    }
