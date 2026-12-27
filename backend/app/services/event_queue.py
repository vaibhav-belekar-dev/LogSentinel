"""Dual-mode event ingestion queue: Valkey/Redis Streams with in-memory fallback."""

from __future__ import annotations

from collections import deque
import json
import os
from typing import Any


STREAM_KEY = os.getenv("VALKEY_STREAM_KEY", "logsentinel:events")
GROUP_NAME = os.getenv("VALKEY_GROUP_NAME", "logsentinel-workers")


class EventQueue:
    def __init__(self, valkey_url: str | None = None) -> None:
        self.valkey_url = (valkey_url if valkey_url is not None else os.getenv("VALKEY_URL", "")).strip()
        self._mem: deque[tuple[str, dict[str, Any]]] = deque()
        self._seq = 0
        self._client = None
        self.backend = "memory"
        if self.valkey_url:
            try:
                import redis  # type: ignore
                self._client = redis.Redis.from_url(self.valkey_url, decode_responses=True)
                self._client.ping()
                try:
                    self._client.xgroup_create(STREAM_KEY, GROUP_NAME, id="0", mkstream=True)
                except Exception:
                    pass
                self.backend = "valkey"
            except Exception:
                self._client = None
                self.backend = "memory"

    def enqueue(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        if self._client is not None:
            pipe = self._client.pipeline()
            for ev in events:
                pipe.xadd(STREAM_KEY, {"payload": json.dumps(ev)})
            pipe.execute()
            return len(events)
        for ev in events:
            self._seq += 1
            self._mem.append((f"mem-{self._seq}", dict(ev)))
        return len(events)

    def dequeue(self, count: int = 100, consumer: str = "worker-1") -> list[tuple[str, dict[str, Any]]]:
        if self._client is not None:
            resp = self._client.xreadgroup(GROUP_NAME, consumer, {STREAM_KEY: ">"}, count=count, block=100)
            out: list[tuple[str, dict[str, Any]]] = []
            for _stream, msgs in resp or []:
                for msg_id, fields in msgs:
                    try:
                        out.append((msg_id, json.loads(fields.get("payload", "{}"))))
                    except Exception:
                        continue
            return out
        items: list[tuple[str, dict[str, Any]]] = []
        for _ in range(min(count, len(self._mem))):
            items.append(self._mem.popleft())
        return items

    def ack(self, msg_ids: list[str]) -> int:
        if not msg_ids:
            return 0
        if self._client is not None:
            return int(self._client.xack(STREAM_KEY, GROUP_NAME, *msg_ids))
        return len(msg_ids)

    def depth(self) -> int:
        if self._client is not None:
            return int(self._client.xlen(STREAM_KEY))
        return len(self._mem)


_default_queue: EventQueue | None = None


def get_queue() -> EventQueue:
    global _default_queue
    if _default_queue is None:
        _default_queue = EventQueue()
    return _default_queue
