from __future__ import annotations

import json
from dataclasses import asdict
from logsentinel.models import Finding


def render_text(findings: list[Finding], total_lines: int, target: str) -> str:
    lines = [
        f"LogSentinel Report — {target}",
        f"Lines scanned: {total_lines} | Findings: {len(findings)}",
        "=" * 60,
    ]
    if not findings:
        lines.append("No anomalies detected.")
        return "\n".join(lines)

    for idx, f in enumerate(findings, start=1):
        lines.append(f"[{idx}] [{f.severity}] {f.title} ({f.rule_id})")
        lines.append(f"    {f.description}")
        if f.evidence:
            lines.append(f"    Sample: {f.evidence[0]}")
    return "\n".join(lines)


def render_json(findings: list[Finding], total_lines: int, target: str) -> str:
    payload = {
        "target": target,
        "total_lines": total_lines,
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def render_markdown(findings: list[Finding], total_lines: int, target: str) -> str:
    lines = [
        f"# LogSentinel Report — `{target}`",
        "",
        f"- **Lines scanned:** {total_lines}",
        f"- **Findings:** {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("No anomalies detected.")
        return "\n".join(lines)

    lines.extend(["| Severity | Rule | Title | Count |", "| :--- | :--- | :--- | ---: |"])
    for f in findings:
        lines.append(f"| {f.severity} | `{f.rule_id}` | {f.title} | {f.count} |")
    lines.append("")
    for f in findings:
        lines.append(f"## [{f.severity}] {f.title}")
        lines.append(f.description)
        if f.evidence:
            lines.append("```text")
            lines.extend(f.evidence[:3])
            lines.append("```")
        lines.append("")
    return "\n".join(lines)


def render_report(findings: list[Finding], total_lines: int, target: str, output_fmt: str = "text") -> str:
    if output_fmt == "json":
        return render_json(findings, total_lines, target)
    if output_fmt == "markdown":
        return render_markdown(findings, total_lines, target)
    return render_text(findings, total_lines, target)