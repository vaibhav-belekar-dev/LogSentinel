from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class CustomRule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    threshold: int = 1


def load_rules(path: str | Path) -> list[CustomRule]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Rules file must contain a JSON array of rule objects.")

    rules: list[CustomRule] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"Rule at index {idx} must be a JSON object.")
        rule_id = str(item["id"])
        title = str(item["title"])
        severity = str(item.get("severity", "MEDIUM")).upper()
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError(f"Invalid severity '{severity}' in rule '{rule_id}'.")
        pattern = re.compile(str(item["pattern"]))
        threshold = int(item.get("threshold", 1))
        rules.append(
            CustomRule(
                rule_id=rule_id,
                title=title,
                severity=severity,
                pattern=pattern,
                threshold=threshold,
            )
        )
    return rules