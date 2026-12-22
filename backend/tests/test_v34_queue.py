import asyncio

from backend.app.services.event_queue import EventQueue
from backend.app.worker import process_once


def test_event_queue_memory_fifo_and_depth():
    q = EventQueue(valkey_url="")
    assert q.backend == "memory"
    assert q.enqueue([{"id": 1}, {"id": 2}, {"id": 3}]) == 3
    assert q.depth() == 3

    batch = q.dequeue(count=2)
    assert len(batch) == 2
    assert batch[0][1]["id"] == 1 and batch[1][1]["id"] == 2
    assert q.ack([b[0] for b in batch]) == 2
    assert q.depth() == 1


def test_worker_process_once_indexes_and_acks():
    q = EventQueue(valkey_url="")
    q.enqueue([{"msg": "a"}, {"msg": "b"}])
    indexed = []

    async def fake_indexer(events):
        indexed.extend(events)
        return len(events)

    count = asyncio.run(process_once(queue=q, indexer=fake_indexer, batch_size=10))
    assert count == 2
    assert [e["msg"] for e in indexed] == ["a", "b"]
    assert q.depth() == 0
