from typing import Any

MITRE_CATALOG: list[dict[str, Any]] = [
    {"id": "T1110", "tactic": "Credential Access", "name": "Brute Force", "platforms": ["Linux", "Windows"]},
    {"id": "T1078", "tactic": "Defense Evasion", "name": "Valid Accounts", "platforms": ["Linux", "Windows"]},
    {"id": "T1548", "tactic": "Privilege Escalation", "name": "Abuse Elevation Control Mechanism", "platforms": ["Linux", "Windows"]},
    {"id": "T1595", "tactic": "Reconnaissance", "name": "Active Scanning", "platforms": ["Linux", "Windows"]},
    {"id": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter", "platforms": ["Linux", "Windows"]},
    {"id": "T1003", "tactic": "Credential Access", "name": "OS Credential Dumping", "platforms": ["Linux", "Windows"]},
    {"id": "T1098", "tactic": "Persistence", "name": "Account Manipulation", "platforms": ["Linux", "Windows"]},
    {"id": "T1071", "tactic": "Command and Control", "name": "Application Layer Protocol", "platforms": ["Linux", "Windows"]},
    {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application", "platforms": ["Linux", "Windows"]},
    {"id": "T1021", "tactic": "Lateral Movement", "name": "Remote Services", "platforms": ["Linux", "Windows"]},
    {"id": "T1053", "tactic": "Persistence", "name": "Scheduled Task/Job", "platforms": ["Linux", "Windows"]},
    {"id": "T1562", "tactic": "Defense Evasion", "name": "Impair Defenses", "platforms": ["Linux", "Windows"]},
]

_KEYWORD_MAP: list[tuple[tuple[str, ...], str, str]] = [
    (("powershell", "-enc", "-encodedcommand", "bash -i", "/dev/tcp/", "nc -e", "cmd.exe"), "T1059", "Execution"),
    (("mimikatz", "sekurlsa", "lsass", "/etc/shadow", "credential dump"), "T1003", "Credential Access"),
    (("chmod +s", "suid", "sudo", "4672", "privilege", "elevat"), "T1548", "Privilege Escalation"),
    (("failed password", "4625", "brute", "auth fail", "invalid user"), "T1110", "Credential Access"),
    (("scan", "nikto", "sqlmap", "nmap", "probe", "/.env"), "T1595", "Reconnaissance"),
    (("4624", "accepted password", "accepted publickey", "valid account"), "T1078", "Defense Evasion"),
    (("cron", "schtasks", "scheduled task", "systemd"), "T1053", "Persistence"),
    (("ssh", "rdp", "winrm", "psexec", "smb"), "T1021", "Lateral Movement"),
    (("useradd", "net user", "4720", "4728", "passwd"), "T1098", "Persistence"),
    (("defender", "iptables -f", "ufw disable", "auditpol", "wevtutil cl"), "T1562", "Defense Evasion"),
    (("sqli", "xss", "rce", "union select", "exploit"), "T1190", "Initial Access"),
    (("beacon", "c2", "dns tunnel", "curl http", "wget http"), "T1071", "Command and Control"),
]


def infer_mitre_mapping(title: str, pattern: str = "") -> tuple[str, str]:
    blob = f"{title} {pattern}".lower()
    for keywords, tech_id, tactic in _KEYWORD_MAP:
        if any(k in blob for k in keywords):
            return tech_id, tactic
    return "", ""


def build_mitre_matrix(rules: list[dict[str, Any]], incidents: list[dict[str, Any]]) -> dict[str, Any]:
    rule_counts: dict[str, int] = {t["id"]: 0 for t in MITRE_CATALOG}
    inc_counts: dict[str, int] = {t["id"]: 0 for t in MITRE_CATALOG}

    # Built-in correlator coverage
    for base_id in ("T1110", "T1078", "T1548", "T1595"):
        rule_counts[base_id] += 1

    for r in rules:
        if r.get("enabled") is False:
            continue
        mid = str(r.get("mitre_id") or "").strip().upper()
        if not mid:
            mid, _ = infer_mitre_mapping(str(r.get("title", "")), str(r.get("pattern", "")))
        if mid in rule_counts:
            rule_counts[mid] += 1

    total_hits = 0
    for inc in incidents:
        tags = inc.get("mitre") or []
        for tag in tags:
            t_upper = str(tag).upper()
            for tid in inc_counts:
                if tid in t_upper:
                    inc_counts[tid] += 1
                    total_hits += 1

    techniques = []
    for item in MITRE_CATALOG:
        tid = item["id"]
        techniques.append({
            **item,
            "rule_count": rule_counts[tid],
            "incident_count": inc_counts[tid],
        })

    covered = sum(1 for t in techniques if t["rule_count"] > 0 or t["incident_count"] > 0)
    return {
        "techniques": techniques,
        "covered_count": covered,
        "total_count": len(techniques),
        "active_incident_hits": total_hits,
    }
