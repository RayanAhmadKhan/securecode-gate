"""In-memory sliding-window rate limiter.

Each key (e.g. "login:<ip>|<username>") keeps the timestamps of its recent hits. A hit is
allowed if fewer than `max_hits` happened in the last `window_seconds`. State is per server
process and resets on restart — acceptable for a single-process local deployment.
Memory is bounded: idle keys are purged once the table grows past MAX_KEYS.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

from fastapi import Request

MAX_KEYS = 10_000


class SlidingWindowRateLimiter:
    def __init__(
        self, max_hits: int, window_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if max_hits <= 0 or window_seconds <= 0:
            raise ValueError("max_hits and window_seconds must be positive")
        self.max_hits = max_hits
        self.window = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> tuple[bool, int]:
        """Record an attempt. Returns (allowed, retry_after_seconds). Denied attempts are not recorded."""
        with self._lock:
            now = self._clock()
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.max_hits:
                retry_after = max(1, math.ceil(hits[0] + self.window - now))
                return False, retry_after
            hits.append(now)
            if len(self._hits) > MAX_KEYS:
                self._purge(now)
            return True, 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def _purge(self, now: float) -> None:
        stale = [k for k, h in self._hits.items() if not h or h[-1] <= now - self.window]
        for k in stale:
            del self._hits[k]


_registry_lock = threading.Lock()


def get_limiter(request: Request, name: str, max_hits: int, window_seconds: float = 60.0) -> SlidingWindowRateLimiter:
    """One limiter per (app, name), created on first use and stored on app.state."""
    with _registry_lock:
        limiters: dict[str, SlidingWindowRateLimiter] = getattr(request.app.state, "rate_limiters", None) or {}
        request.app.state.rate_limiters = limiters
        if name not in limiters:
            limiters[name] = SlidingWindowRateLimiter(max_hits, window_seconds)
        return limiters[name]
