"""Camera dashboard presence (v1.1).

Each Camera dashboard on its own port keeps one presence WebSocket open. When the last one
for a camera closes and stays closed for DEMO_DISCONNECT_GRACE_S (a reload reconnects well
within it), demo mode tells the agent the dashboard is gone: transmission stops (state
DISCONNECTED) until the dashboard returns. Outside demo mode presence is only displayed.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from nvrproto.errors import ApiError

from .runtime import SYSTEM_IDENTITY

if TYPE_CHECKING:
    from .gateway import Gateway

log = logging.getLogger("supervisor.presence")


class PresenceTracker:
    def __init__(self, gw: "Gateway") -> None:
        self.gw = gw
        self.counts: dict[str, int] = {}
        self._timers: dict[str, asyncio.Task] = {}

    def present(self, camera_id: str) -> bool:
        return self.counts.get(camera_id, 0) > 0

    async def opened(self, camera_id: str) -> None:
        self.counts[camera_id] = self.counts.get(camera_id, 0) + 1
        timer = self._timers.pop(camera_id, None)
        if timer is not None:
            timer.cancel()
        if self.counts[camera_id] == 1:
            await self._notify(camera_id, True)
            self.gw.hub.record("CAMERA_DASHBOARD_OPENED", f"{self.gw.camera_name(camera_id)}: 대시보드 연결",
                               source=camera_id)

    def closed(self, camera_id: str) -> None:
        count = max(0, self.counts.get(camera_id, 0) - 1)
        self.counts[camera_id] = count
        if count == 0 and camera_id not in self._timers:
            self._timers[camera_id] = asyncio.create_task(self._expire(camera_id))

    async def _expire(self, camera_id: str) -> None:
        try:
            await asyncio.sleep(self.gw.settings.disconnect_grace_s)
        except asyncio.CancelledError:
            return
        self._timers.pop(camera_id, None)
        if self.counts.get(camera_id, 0) > 0:
            return
        self.gw.hub.record("CAMERA_DASHBOARD_CLOSED", f"{self.gw.camera_name(camera_id)}: 대시보드 닫힘",
                           "warn", camera_id)
        await self._notify(camera_id, False)

    async def _notify(self, camera_id: str, present: bool) -> None:
        if not self.gw.settings.demo_mode:
            return
        try:
            await self.gw.backends.camera(camera_id).call("POST", "/presence", SYSTEM_IDENTITY,
                                                          {"present": present}, 5.0)
        except ApiError as exc:
            log.warning("presence update for camera %s failed: %s", camera_id[:8], exc.message)

    def forget(self, camera_ids: set[str]) -> None:
        for camera_id in list(self.counts):
            if camera_id not in camera_ids:
                self.counts.pop(camera_id, None)
                timer = self._timers.pop(camera_id, None)
                if timer is not None:
                    timer.cancel()
