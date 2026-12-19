"""Bounded per-viewer queue of verified fMP4 segments (FR-03).

At most 3 media segments wait per viewer. A slow viewer drops the backlog and resumes at the
latest init, so it never blocks ingest, verification or other viewers. Items only need `kind`.
"""

from __future__ import annotations

import asyncio
from collections import deque

from .envelope import KIND_INIT

MAX_QUEUED_MEDIA = 3


class LiveQueue:
    def __init__(self) -> None:
        self.queue: deque = deque()
        self.ready = asyncio.Event()
        self.dropped = 0
        self.closed = False

    def offer(self, item, latest_init) -> None:
        if item.kind == KIND_INIT:
            self.queue.clear()
            self.queue.append(item)
        else:
            if not self.queue and latest_init is None:
                return
            media = sum(1 for queued in self.queue if queued.kind != KIND_INIT)
            if media >= MAX_QUEUED_MEDIA:
                self.dropped += media
                self.queue.clear()
                if latest_init is not None:
                    self.queue.append(latest_init)
            self.queue.append(item)
        self.ready.set()

    def clear(self) -> None:
        self.queue.clear()

    async def next(self):
        while not self.queue:
            if self.closed:
                return None
            self.ready.clear()
            await self.ready.wait()
        return self.queue.popleft()

    def close(self) -> None:
        self.closed = True
        self.ready.set()
