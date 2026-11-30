from __future__ import annotations

from collections import Counter, defaultdict
from typing import Iterable
from logsentinel.models import Finding, LogEvent
from logsentinel.rules import CustomRule

SENSITIVE_PATHS = (
    "/.env",
    "/.git",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "/xmlrpc.php",
    "/etc/passwd",
)


def analyze_events(
    events: Iterable[LogEvent],
    threshold: int = 5,
    custom_rules: list[CustomRule] | None = None,
) -> list[Finding]:
    event_list = list(events)
    findings: list[Finding] = []

    auth_failures_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    web_probes_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    http_5xx_events: list[LogEvent] = []
    error_events: list[LogEvent] = []
    critical_events: list[LogEvent] = []
    sudo_events: list[LogEvent] = []

    for ev in event_list:
        msg_lower = ev.message.lower()

        if ev.source == "auth":
            if "failed password" in msg_lower or "authentication failure" in msg_lower or "invalid user" in msg_lower:
                if ev.ip:
                    auth_failures_by_ip[ev.ip].append(ev)
            if "sudo:" in msg_lower and "command=" in msg_lower:
                sudo_events.append(ev)

        if ev.source == "nginx":
            path_lower = (ev.path or "").lower()
            is_sensitive = any(p in path_lower for p in SENSITIVE_PATHS) or ".." in path_lower
            if is_sensitive or (ev.status_code in {401, 403, 404}):
                if ev.ip:
                    web_probes_by_ip[ev.ip].append(ev)
            if ev.status_code is not None and ev.status_code >= 500:
                http_5xx_events.append(ev)

        if ev.level == "CRITICAL":
            critical_events.append(ev)
        elif ev.level == "ERROR":
            error_events.append(ev)

    for ip, evs in sorted(auth_failures_by_ip.items(), key=lambda x: len(x[1]), reverse=True):
        if len(evs) >= threshold:
            severity = "CRITICAL" if len(evs) >= threshold * 4 else "HIGH"
            findings.append(
                Finding(
                    rule_id="AUTH_BRUTE_FORCE",
                    title=f"Possible SSH/Auth brute force from {ip}",
                    severity=severity,
                    description=f"Detected {len(evs)} failed authentication attempts from {ip} (threshold: {threshold}).",
                    count=len(evs),
                    evidence=[e.raw for e in evs[:5]],
                )
            )

    for ip, evs in sorted(web_probes_by_ip.items(), key=lambda x: len(x[1]), reverse=True):
        sensitive_hits = [
            e for e in evs
            if any(p in (e.path or "").lower() for p in SENSITIVE_PATHS) or ".." in (e.path or "")
        ]
        if sensitive_hits or len(evs) >= threshold:
            severity = "HIGH" if sensitive_hits else "MEDIUM"
            paths = Counter(e.path for e in evs if e.path).most_common(3)
            path_summary = ", ".join(f"{p} ({c})" for p, c in paths)
            findings.append(
                Finding(
                    rule_id="WEB_SCANNER_PROBE",
                    title=f"Suspicious web probing from {ip}",
                    severity=severity,
                    description=f"{len(evs)} suspicious/4xx requests from {ip}. Top paths: {path_summary}.",
                    count=len(evs),
                    evidence=[e.raw for e in evs[:5]],
                )
            )

    if len(http_5xx_events) >= threshold:
        findings.append(
            Finding(
                rule_id="HTTP_5XX_SPIKE",
                title="HTTP 5xx server error spike",
                severity="HIGH",
                description=f"Detected {len(http_5xx_events)} HTTP 5xx responses (threshold: {threshold}).",
                count=len(http_5xx_events),
                evidence=[e.raw for e in http_5xx_events[:5]],
            )
        )

    if critical_events:
        findings.append(
            Finding(
                rule_id="CRITICAL_LOG_EVENTS",
                title="Critical log events detected",
                severity="CRITICAL",
                description=f"Detected {len(critical_events)} CRITICAL/FATAL log entries.",
                count=len(critical_events),
                evidence=[e.raw for e in critical_events[:5]],
            )
        )

    if len(error_events) >= threshold:
        findings.append(
            Finding(
                rule_id="APP_ERROR_BURST",
                title="Application error burst",
                severity="MEDIUM",
                description=f"Detected {len(error_events)} ERROR-level events (threshold: {threshold}).",
                count=len(error_events),
                evidence=[e.raw for e in error_events[:5]],
            )
        )

    if sudo_events:
        findings.append(
            Finding(
                rule_id="SUDO_AUDIT",
                title="Sudo privilege executions",
                severity="LOW",
                description=f"Recorded {len(sudo_events)} sudo command execution(s).",
                count=len(sudo_events),
                evidence=[e.raw for e in sudo_events[:5]],
            )
        )

    for rule in custom_rules or []:
        matched = [e for e in event_list if rule.pattern.search(e.raw or e.message)]
        if len(matched) >= rule.threshold:
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    description=f"Custom rule '{rule.rule_id}' matched {len(matched)} event(s) (threshold: {rule.threshold}).",
                    count=len(matched),
                    evidence=[e.raw for e in matched[:5]],
                )
            )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), -f.count))
    return findings