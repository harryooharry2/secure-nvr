"""Small shared helpers for the Supervisor."""

from __future__ import annotations

import datetime as dt
import time


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now_ms() -> int:
    return time.time_ns() // 1_000_000
