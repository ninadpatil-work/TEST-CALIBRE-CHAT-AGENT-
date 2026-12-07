from __future__ import annotations

import threading
import time


class FixedWindowLimiter:
    """Small single-process demo limiter; use a shared gateway/store in a multi-worker deployment."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, float]] = {}

    def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            count, started = self._windows.get(key, (0, now))
            if now - started >= window_seconds:
                count, started = 0, now
            count += 1
            self._windows[key] = (count, started)
            return count <= limit

    def reset(self, key: str) -> None:
        with self._lock:
            self._windows.pop(key, None)
