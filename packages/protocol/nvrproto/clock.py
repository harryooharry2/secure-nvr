"""Shared monotonic clock (integer ns) and sleep/wake detection.

On macOS `time.monotonic_ns` stops while the machine sleeps, whereas
`CLOCK_MONOTONIC` keeps counting; a divergence means trust in the schedule is lost.
"""

from __future__ import annotations

import time
from typing import Callable, Protocol


class Clock(Protocol):
    def monotonic_ns(self) -> int: ...
    def wall_ms(self) -> int: ...


class SystemClock:
    def monotonic_ns(self) -> int:
        return time.monotonic_ns()

    def wall_ms(self) -> int:
        return time.time_ns() // 1_000_000


class FakeClock:
    """Virtual clock for tests."""

    def __init__(self, start_ns: int = 1_000_000_000_000, wall_ms: int = 1_800_000_000_000) -> None:
        self.now_ns = start_ns
        self._wall_offset = wall_ms - start_ns // 1_000_000

    def monotonic_ns(self) -> int:
        return self.now_ns

    def wall_ms(self) -> int:
        return self.now_ns // 1_000_000 + self._wall_offset

    def advance(self, ns: int) -> None:
        self.now_ns += ns

    def set(self, ns: int) -> None:
        self.now_ns = ns


def _sleep_inclusive_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class SleepWatchdog:
    def __init__(self, threshold_ns: int = 1_000_000_000,
                 awake_clock: Callable[[], int] = time.monotonic_ns,
                 boot_clock: Callable[[], int] = _sleep_inclusive_ns) -> None:
        self.threshold_ns = threshold_ns
        self._awake = awake_clock
        self._boot = boot_clock
        self._last_awake = awake_clock()
        self._last_boot = boot_clock()

    def check(self) -> bool:
        """True when the host slept (or the clocks diverged) since the last check."""
        awake, boot = self._awake(), self._boot()
        drift = (boot - self._last_boot) - (awake - self._last_awake)
        self._last_awake, self._last_boot = awake, boot
        return abs(drift) > self.threshold_ns
