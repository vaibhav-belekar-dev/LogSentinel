from datetime import datetime, timezone
from typing import Any
from uuid import uuid4
from pydantic import BaseModel, Field

class NormalizedEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ingested_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_id: str = "upload"
    hostname: str = "unknown"
    platform: str = "linux"
    event_category: str = "system"
    event_type: str = "log_entry"
    username: str | None = None
    source_ip: str | None = None
    severity: str = "low"
    source: str = "generic"
    original_event_id: int | str | None = None
    message: str = ""
    raw_event: dict[str, Any] | str = Field(default_factory=dict)

class IngestBatch(BaseModel):
    events: list[NormalizedEvent]