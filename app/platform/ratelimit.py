"""Rate limiting: in-memory sliding window (dev) with a Redis-ready seam.

The limiter interface (`allow(key) -> bool`) is intentionally tiny so a
shared Redis-backed implementation can replace the in-memory one for
multi-instance deployments without touching callers. Multi-instance
deployments must use a shared limiter — the in-memory fallback is
per-process and documented as development-grade.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, limit_per_minute: int) -> None:
        self.limit = max(1, int(limit_per_minute))
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        window_start = now - 60.0
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= window_start:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
