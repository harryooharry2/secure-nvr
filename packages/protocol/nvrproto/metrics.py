"""Small rolling-window statistics for dashboard metrics."""

from __future__ import annotations

import time
from collections import deque
from typing import Callable

import psutil

_process = psutil.Process()


def process_usage() -> dict:
    """CPU % of one core since the previous call (status is polled every second) and resident memory."""
    return {"cpuPercent": round(_process.cpu_percent(None), 1), "rssBytes": _process.memory_info().rss}


class RateWindow:
    """Frames and bits per second over the fragments that arrived in the last `window_s` seconds.

    The rate is measured between the first and the last arrival, so the first fragment's
    content is excluded (it arrived at the start of the span). A stream that stopped
    delivering for `stale_s` reports zero.
    """

    def __init__(self, window_s: float = 5.0, stale_s: float = 1.0,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self.window_s = window_s
        self.stale_s = stale_s
        self.monotonic = monotonic
        self._events: deque[tuple[float, int, int]] = deque()

    def _trim(self, now: float) -> None:
        while self._events and now - self._events[0][0] > self.window_s:
            self._events.popleft()

    def add(self, frames: int, size: int) -> None:
        now = self.monotonic()
        self._events.append((now, frames, size))
        self._trim(now)

    def clear(self) -> None:
        self._events.clear()

    def values(self) -> tuple[float, int]:
        now = self.monotonic()
        self._trim(now)
        if len(self._events) < 2 or now - self._events[-1][0] > self.stale_s:
            return 0.0, 0
        span = self._events[-1][0] - self._events[0][0]
        if span <= 0:
            return 0.0, 0
        later = list(self._events)[1:]
        frames = sum(event[1] for event in later)
        size = sum(event[2] for event in later)
        return round(frames / span, 1), int(size * 8 / span)


class Samples:
    def __init__(self, size: int = 600) -> None:
        self.values: deque[float] = deque(maxlen=size)

    def add(self, value: float) -> None:
        self.values.append(float(value))

    def percentile(self, p: float) -> float | None:
        if not self.values:
            return None
        ordered = sorted(self.values)
        index = min(len(ordered) - 1, max(0, round(p / 100 * (len(ordered) - 1))))
        return round(ordered[index], 1)

    def summary(self) -> dict:
        return {"p50": self.percentile(50), "p95": self.percentile(95), "p99": self.percentile(99),
                "count": len(self.values)}
