"""Zero-cost local SOC investigation assistant that explains all events and incidents in plain English."""

from __future__ import annotations

from typing import Any

from backend.app.services.playbook_store import get_playbook


_SEV_SCORE = {"critical": 95, "high": 80, "medium": 55, "low": 25, "info": 10}

_EVENT_MEANING = {
    "login_failure": ("Failed Login Attempt", "Someone tried to log in with a wrong password or invalid account. If this repeats, it could be a password-guessing (brute-force) attack."),
    "login_success": ("Successful Login", "An account signed in successfully. Make sure this user and IP address are expected, especially after failed logins."),
    "account_locked": ("Account Locked Out", "Too many failed login attempts locked an account. Check whether the user forgot their password or someone is trying to break in."),
    "account_created": ("New Account Created", "A new user account was added. Confirm an admin approved this, because attackers sometimes create hidden accounts."),
    "privilege_assigned": ("Admin Privileges Assigned", "An account was given special admin rights. Check whether this person is supposed to have full control of the machine."),
    "sudo_command": ("Admin (sudo) Command Run", "A user ran a privileged admin command. Attackers often do this to read passwords, install tools, or take over the system."),
    "process_create": ("New Program Started", "A program or process was launched on this computer. Check the command line to make sure it is normal software and not a suspicious script."),
    "powershell": ("PowerShell Command Run", "Windows PowerShell executed a command or script. Attackers often abuse PowerShell for hidden or encoded commands."),
    "user_auth": ("Linux Login Check", "Linux checked a login request (for example via SSH). Check whether it passed or failed and who tried to connect."),
    "execve": ("Program Executed (Linux)", "Linux started a command or program. Review the command details if the user or host is unusual."),
    "syscall": ("System Action Recorded (Linux)", "Linux recorded a low-level system call via auditd. Worth reviewing when paired with failed logins or privilege changes."),
    "web_probe": ("Suspicious Web Request", "Someone requested unusual or sensitive web URLs (like .env, /admin, or ../). This often means a scanner or attacker looking for weaknesses."),
    "port_scan": ("Network Port Scan", "One IP checked many ports quickly to see what services are open. This is commonly the first step before an attack."),
    "file_access": ("Sensitive File Accessed", "A file was opened, changed, or deleted. Confirm the user actually needs access to that file."),
    "service_error": ("Service Error or Crash", "An application or system service reported an error. Usually a bug or misconfiguration, but repeated crashes can signal an attack."),
}


def _infer_plain_meaning(ev_type: str, title: str, message: str, category: str) -> tuple[str, str]:
    if ev_type in _EVENT_MEANING:
        return _EVENT_MEANING[ev_type]
    blob = f"{ev_type} {title} {message} {category}".lower()
    if any(k in blob for k in ("brute force", "failed password", "4625", "invalid user", "login fail")):
        return _EVENT_MEANING["login_failure"]
    if any(k in blob for k in ("accepted password", "4624", "login success", "logged on")):
        return _EVENT_MEANING["login_success"]
    if any(k in blob for k in ("4672", "special privilege", "privilege escalation", "priv esc")):
        return _EVENT_MEANING["privilege_assigned"]
    if any(k in blob for k in ("sudo", "etc/shadow", "root")):
        return _EVENT_MEANING["sudo_command"]
    if any(k in blob for k in ("powershell", "encodedcommand", "-enc ")):
        return _EVENT_MEANING["powershell"]
    if any(k in blob for k in ("sysmon", "process", "cmd.exe", "bash", "execve")):
        return _EVENT_MEANING["process_create"]
    if any(k in blob for k in ("sql", "xss", ".env", "/admin", "404", "probe", "traversal", "nikto")):
        return _EVENT_MEANING["web_probe"]
    if any(k in blob for k in ("scan", "nmap", "port")):
        return _EVENT_MEANING["port_scan"]
    if any(k in blob for k in ("4740", "locked out", "lockout")):
        return _EVENT_MEANING["account_locked"]
    if any(k in blob for k in ("4720", "useradd", "account created", "new user")):
        return _EVENT_MEANING["account_created"]
    if any(k in blob for k in ("file", "deleted", "modified", "chmod", "chown")):
        return _EVENT_MEANING["file_access"]
    if any(k in blob for k in ("error", "fatal", "crash", "exception", "timeout")):
        return _EVENT_MEANING["service_error"]
    if category:
        return (
            f"{category.title()} Activity",
            f"A {category.lower()} event was recorded. Check the details below to confirm whether it looks normal for this computer and user.",
        )
    return (
        "Security Event",
        "Something unusual was recorded in the logs. Check the time, user, and IP address below to decide if it needs action.",
    )


def explain_incident(incident: dict[str, Any]) -> dict[str, Any]:
    ev_type = str(incident.get("event_type") or "").lower().strip()
    sev = str(incident.get("severity") or "medium").lower()
    host = str(incident.get("hostname") or incident.get("host") or "").strip()
    ip = str(incident.get("source_ip") or incident.get("src_ip") or "").strip()
    user = str(incident.get("username") or "").strip()
    raw_title = str(incident.get("title") or "").strip()
    message = str(incident.get("message") or "").strip()
    category = str(incident.get("event_category") or "").strip()
    stages = incident.get("stages") or []
    mitre = str(incident.get("mitre_technique") or incident.get("mitre_id") or "").strip()
    ev_count = int(incident.get("event_count") or incident.get("count") or len(stages) or 1)

    friendly_title, meaning = _infer_plain_meaning(ev_type, raw_title, message, category)
    title = raw_title or friendly_title

    base = _SEV_SCORE.get(sev, 50)
    score = min(100, base + (5 if len(stages) >= 3 else 0) + (5 if ev_count >= 10 else 0))

    pb = get_playbook(mitre) if mitre else None
    actions = list((pb or {}).get("steps") or [])
    if not actions:
        actions = [
            "Check other logs around this same time to see what happened before and after.",
            "Confirm if this user and IP address normally access this computer.",
        ]
    if ip:
        actions.append(f"Look up {ip} - if it looks suspicious or unknown, block it at your firewall.")
    if score >= 80 and host:
        actions.append(f"If you confirm a real attack, temporarily disconnect {host} from the network.")

    pivots: list[str] = []
    if ip:
        pivots.append(f"ip:{ip}")
    if host:
        pivots.append(f"host:{host}")
    if user:
        pivots.append(f"user:{user}")

    who = f" as '{user}'" if user else ""
    where = f" on {host}" if host else ""
    from_ip = f" from {ip}" if ip else ""
    evt_word = "1 event" if ev_count == 1 else f"{ev_count} events"
    stage_txt = f" Steps seen: {' -> '.join(str(s) for s in stages)}." if stages else ""

    summary = f"{title}{who}{where}{from_ip} ({evt_word}). {meaning}{stage_txt}"

    fp_checks = [
        "Could this just be a normal user mistake (like a mistyped password)?",
        "Is this IP from a trusted office network, VPN, or your own test machine?",
        "Was there scheduled maintenance or a security scan running at this time?",
    ]

    return {
        "incident_id": str(incident.get("incident_id") or incident.get("id") or ""),
        "title": title,
        "risk_level": "critical" if score >= 90 else ("high" if score >= 75 else ("medium" if score >= 45 else "low")),
        "risk_score": score,
        "summary": summary,
        "mitre_technique": mitre or "N/A",
        "playbook_title": (pb or {}).get("title") or "",
        "recommended_actions": actions,
        "false_positive_checks": fp_checks,
        "pivot_queries": pivots,
    }
