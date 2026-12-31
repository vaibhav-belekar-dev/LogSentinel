from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class LogEvent:
    source: str
    level: str
    message: str
    timestamp: datetime | None = None
    ip: str | None = None
    user: str | None = None
    status_code: int | None = None
    path: str | None = None
    raw: str = ""


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    description: str
    count: int
    evidence: list[str] = field(default_factory=list)
    mitre_id: str | None = None