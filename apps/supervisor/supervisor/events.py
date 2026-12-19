"""Live system events (v1.1): camera stream states pushed by the agents, and the event log.

Each running Camera agent has one /events socket to the gateway; its state changes reach every
dashboard's SSE stream at once (no polling interval). Out-of-order updates are dropped by
stateVersion. The log keeps the newest entries only, and holds identifiers, states and reasons -
never credentials, tokens, keys or seeds.
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import time
from collections import deque
from typing import Callable

import aiohttp

from nvrproto.errors import ApiError

from .backends import Backends
from .runtime import SYSTEM_IDENTITY

log = logging.getLogger("supervisor.events")

EVENT_LOG_SIZE = 500
LISTENER_QUEUE = 512
FEED_RETRY_MIN_S, FEED_RETRY_MAX_S = 0.5, 5.0
WARN_TYPES = ("CAMERA_DISCONNECTED", "CAMERA_STREAM_ERROR")
STATE_MESSAGES = {
    "CAMERA_STREAM_STARTED": "송신 시작",
    "CAMERA_STREAM_RESUMED": "송신 재개",
    "CAMERA_STREAM_PAUSED": "일시 정지 (송신 중단)",
    "CAMERA_STREAM_STOPPED": "송신 중지",
    "CAMERA_STREAM_ENDED": "영상 종료 (송신 중단)",
    "CAMERA_DISCONNECTED": "연결 끊김 (송신 중단)",
    "CAMERA_STREAM_ERROR": "스트림 오류",
    "CAMERA_SOURCE_CHANGED": "입력 변경",
}


def now_ms() -> int:
    return time.time_ns() // 1_000_000


class EventHub:
    def __init__(self, describe: Callable[[str], str] | None = None) -> None:
        self.describe = describe or (lambda camera_id: camera_id[:8])
        self.camera_states: dict[str, dict] = {}
        self.log: deque[dict] = deque(maxlen=EVENT_LOG_SIZE)
        self._listeners: set[asyncio.Queue] = set()
        self._ids = itertools.count(1)

    # ------------------------------------------------------------------ listeners (SSE streams)
    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(LISTENER_QUEUE)
        self._listeners.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._listeners.discard(queue)

    def _broadcast(self, message: dict) -> None:
        for queue in list(self._listeners):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                # A stalled SSE client misses updates; it still gets the full state on its next snapshot.
                pass

    # ------------------------------------------------------------------ camera stream state
    def camera_event(self, event: dict) -> bool:
        camera_id = event.get("cameraId")
        version = event.get("stateVersion")
        if not isinstance(camera_id, str) or type(version) is not int:
            return False
        current = self.camera_states.get(camera_id)
        if current is not None and current["stateVersion"] >= version:
            return False
        event = {**event, "cameraName": self.describe(camera_id), "receivedMs": now_ms()}
        self.camera_states[camera_id] = event
        self._broadcast({"channel": "stream", "event": event})
        kind = event.get("type")
        if kind in STATE_MESSAGES:
            reason = event.get("reason")
            message = f"{self.describe(camera_id)}: {STATE_MESSAGES[kind]}" + (f" ({reason})" if reason else "")
            self.record(kind, message, "warn" if kind in WARN_TYPES else "info", camera_id,
                        {"state": event.get("state"), "stateVersion": version,
                         "lastFrameSequence": event.get("lastFrameSequence"), "streamId": event.get("streamId")})
        return True

    def source_changed(self, camera_id: str, source: dict) -> None:
        self.record("CAMERA_SOURCE_CHANGED", f"{self.describe(camera_id)}: 입력 변경 ({source.get('type')})",
                    "info", camera_id, {"sourceRevision": source.get("sourceRevision")})
        self._broadcast({"channel": "source", "cameraId": camera_id, "source": source})

    def forget_camera(self, camera_id: str) -> None:
        self.camera_states.pop(camera_id, None)

    # ------------------------------------------------------------------ log
    def record(self, kind: str, message: str, level: str = "info", source: str | None = None,
               data: dict | None = None) -> dict:
        entry = {"id": next(self._ids), "ts": now_ms(), "level": level, "type": kind, "source": source,
                 "message": message[:300], "data": data or {}}
        self.log.append(entry)
        self._broadcast({"channel": "log", "entry": entry})
        return entry

    def entries(self, limit: int = 200) -> list[dict]:
        return list(self.log)[-limit:]

    def clear(self) -> None:
        self.log.clear()
        self._broadcast({"channel": "log-cleared"})


class CameraEventFeeds:
    """One /events subscription per running Camera agent; reconnects until the camera is removed."""

    def __init__(self, backends: Backends, hub: EventHub) -> None:
        self.backends = backends
        self.hub = hub
        self._tasks: dict[str, asyncio.Task] = {}

    def connected(self, camera_id: str) -> bool:
        task = self._tasks.get(camera_id)
        return task is not None and not task.done()

    async def reconcile(self, camera_ids: list[str]) -> None:
        wanted = set(camera_ids)
        for camera_id in [c for c in self._tasks if c not in wanted]:
            task = self._tasks.pop(camera_id)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self.hub.forget_camera(camera_id)
        for camera_id in wanted:
            if camera_id not in self._tasks or self._tasks[camera_id].done():
                self._tasks[camera_id] = asyncio.create_task(self._follow(camera_id), name=f"events-{camera_id[:8]}")

    async def _follow(self, camera_id: str) -> None:
        backoff = FEED_RETRY_MIN_S
        headers = dict(SYSTEM_IDENTITY)
        while True:
            try:
                socket = await self.backends.camera(camera_id).websocket("/events", headers)
                backoff = FEED_RETRY_MIN_S
                try:
                    async for message in socket:
                        if message.type != aiohttp.WSMsgType.TEXT:
                            break
                        try:
                            self.hub.camera_event(message.json())
                        except ValueError:
                            continue
                finally:
                    await socket.close()
            except (ApiError, aiohttp.ClientError, OSError):
                pass
            await asyncio.sleep(backoff)
            backoff = min(FEED_RETRY_MAX_S, backoff * 2)

    async def close(self) -> None:
        await self.reconcile([])
