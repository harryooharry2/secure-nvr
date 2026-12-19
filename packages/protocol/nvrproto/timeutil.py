"""Display timestamps (UTC). Protocol timing never uses these; it uses the shared monotonic clock."""

from __future__ import annotations

import datetime as dt


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
