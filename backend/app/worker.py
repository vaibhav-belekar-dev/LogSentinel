"""Background worker that consumes event batches from EventQueue and indexes them."""

from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable

from backend.app.services.event_queue import EventQueue, get_queue
from backend.app.services.opensearch_client import bulk_index_events

log = logging.getLogger("logsentinel.worker")


async def process_once(
    queue: EventQueue | None = None,
    indexer: Callable[[list[dict]], Awaitable[int]] | None = None,
    batch_size: int = 100,
) -> int:
    q = queue or get_queue()
    idx_fn = indexer or bulk_index_events
    items = q.dequeue(count=batch_size)
    if not items:
        return 0
    ids = [mid for mid, _ in items]
    events = [ev for _, ev in items]
    await idx_fn(events)
    q.ack(ids)
    return len(events)


async def run_forever(poll_seconds: float = 0.5) -> None:
    q = EventQueue()
    log.info("LogSentinel worker started (backend=%s)", q.backend)
    while True:
        try:
            n = await process_once(q)
            if n == 0:
                await asyncio.sleep(poll_seconds)
        except Exception as exc:
            log.warning("Worker batch failed, retrying: %s", exc)
            await asyncio.sleep(2.0)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_forever())
