"""Zero-dependency sliding-window API rate limiter."""

from __future__ import annotations

from collections import defaultdict, deque
import time


class SlidingWindowRateLimiter:
    def __init__(self, limit_per_minute: int = 120) -> None:
        self.limit = max(0, int(limit_per_minute))
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, now: float | None = None) -> tuple[bool, int]:
        if self.limit == 0:
            return True, 0
        ts = time.monotonic() if now is None else now
        window_start = ts - 60.0
        q = self._hits[key]
        while q and q[0] <= window_start:
            q.popleft()
        if len(q) >= self.limit:
            return False, 0
        q.append(ts)
        return True, max(0, self.limit - len(q))
