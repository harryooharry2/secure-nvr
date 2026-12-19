"""NVR control center actions (v1.1): configuration by count, camera and Manager operations.

The gateway checks the caller (an nvr_operator session, origin, CSRF, idempotency) before any
of this runs; agents then receive the system identity with the operator's name for logs.
Camera actions go through the same agent endpoints as the Camera dashboard, so the stream
state machine (and its events) is identical whichever dashboard issued the command.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from nvrproto.db import Database
from nvrproto.errors import ApiError

from .backends import UnixBackend
from .runtime import SYSTEM_IDENTITY
from .util import utc_now

if TYPE_CHECKING:
    from .gateway import Gateway

log = logging.getLogger("supervisor.control")

CAMERA_ACTIONS = ("start", "pause", "resume", "stop", "reconnect")
MANAGER_ACTIONS = ("connect", "disconnect", "reconnect")
TOPOLOGY_WAIT_S = 180.0


def system_headers(actor: str) -> dict[str, str]:
    return {**SYSTEM_IDENTITY, "X-NVR-User": actor}


async def call(backend: UnixBackend, method: str, path: str, actor: str, body=None, timeout_s: float = 15.0):
    status, payload = await backend.call(method, path, system_headers(actor), body, timeout_s)
    if status >= 400:
        payload = payload or {}
        raise ApiError(status, payload.get("code", "BACKEND_ERROR"), payload.get("message", f"HTTP {status}"),
                       retryable=bool(payload.get("retryable")))
    return payload


class Preferences:
    """Operator choices that persist across restarts (window layout). Never secrets."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, key: str, default: str | None = None) -> str | None:
        row = self.db.one("SELECT value FROM system_settings WHERE key = ?", (key,))
        return row["value"] if row else default

    def set(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                        (key, value, utc_now()))


class SystemControl:
    def __init__(self, gw: "Gateway") -> None:
        self.gw = gw

    # ------------------------------------------------------------------ configuration
    def plan_counts(self, cameras: int, managers: int) -> tuple[list[str], dict]:
        """Removal ids for a decrease: the highest-numbered instances go first; others are untouched."""
        settings = self.gw.settings
        for kind, count in (("camera", cameras), ("manager", managers)):
            low, high = settings.limits(kind)
            if type(count) is not int or not low <= count <= high:
                raise ApiError(422, "OUT_OF_RANGE", f"{kind} count must be {low}..{high}")
        remove: list[str] = []
        for kind, count in (("camera", cameras), ("manager", managers)):
            running = sorted(self.gw.topology.running(kind), key=lambda r: r["slot_index"])
            remove += [row["id"] for row in running[count:]]
        return remove, {"cameraCount": cameras, "managerCount": managers}

    async def apply_counts(self, cameras: int, managers: int, actor: str) -> dict:
        remove, target = self.plan_counts(cameras, managers)
        current = {"cameraCount": len(self.gw.topology.running("camera")),
                   "managerCount": len(self.gw.topology.running("manager"))}
        if current == target:
            return {"jobId": None, "revision": self.gw.topology.revision(), "changed": False}
        result = await self.gw.topology.apply(cameras, managers, remove, self.gw.topology.revision(), actor=actor)
        self.gw.hub.record("CONFIG_APPLIED", f"구성 적용: Camera {current['cameraCount']}→{cameras}, "
                                             f"Manager {current['managerCount']}→{managers} ({actor})")
        return {**result, "changed": True}

    async def wait_topology(self, job_id: str | None, timeout_s: float = TOPOLOGY_WAIT_S) -> dict | None:
        if job_id is None:
            return None
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while loop.time() < deadline:
            job = self.gw.topology.job(job_id)
            if job["status"] != "RUNNING" and self.gw.topology.snapshot()["activeJobId"] is None:
                await self.gw.after_topology_change()
                return job
            await asyncio.sleep(0.25)
        raise ApiError(504, "TOPOLOGY_TIMEOUT", "the configuration change did not finish in time", retryable=True)

    # ------------------------------------------------------------------ cameras
    def start_payload(self, camera_id: str) -> dict:
        source = self.gw.sources.source(camera_id)
        if source["type"] is None:
            raise ApiError(409, "SOURCE_NOT_READY", "select an input first")
        if source["type"] != "MP4":
            raise ApiError(409, "BROWSER_INPUT", "YouTube input starts from the Camera dashboard (tab share)")
        asset = source.get("asset") or {}
        return {"sourceRevision": source["revision"], "type": "MP4",
                "path": self.gw.sources.asset_path(camera_id, source["assetId"]).name, "loop": bool(source["loop"]),
                "durationSec": asset.get("durationSec")}

    async def camera_status(self, camera_id: str) -> dict:
        return await call(self.gw.backends.camera(camera_id), "GET", "/status", "supervisor", timeout_s=3.0)

    async def camera_action(self, camera_id: str, action: str, actor: str) -> dict:
        if action not in CAMERA_ACTIONS:
            raise ApiError(404, "NOT_FOUND", "unknown camera action")
        self.gw.instance("camera", camera_id)
        backend = self.gw.backends.camera(camera_id)
        name = self.gw.camera_name(camera_id)
        if action == "reconnect":
            result = await call(self.gw.backends.nvr, "POST", f"/channels/{camera_id}/reconnect", actor)
        elif action == "stop":
            result = await call(backend, "POST", "/stop", actor, {})
            self.gw.captures.discard(camera_id)
        elif action in ("pause", "resume"):
            result = await call(backend, "POST", "/playback", actor,
                                {"action": "pause" if action == "pause" else "play"})
        else:
            status = await self.camera_status(camera_id)
            payload = self.start_payload(camera_id)
            playback = status.get("playback") or {}
            if not playback.get("playing") or playback.get("ended"):
                await call(backend, "POST", "/playback", actor,
                           {"action": "play", "sourceRevision": payload["sourceRevision"],
                            "durationSec": payload["durationSec"], "loop": payload["loop"]})
            if status.get("transmission") == "ENABLED":
                result = await self.camera_status(camera_id)
            else:
                result = await call(backend, "POST", "/start", actor, payload)
        self.gw.hub.record("OPERATOR_ACTION", f"{name}: {action} ({actor})", source=camera_id)
        return result or {}

    # ------------------------------------------------------------------ managers
    async def manager_action(self, manager_id: str, action: str, actor: str) -> dict:
        if action not in MANAGER_ACTIONS:
            raise ApiError(404, "NOT_FOUND", "unknown Manager action")
        self.gw.instance("manager", manager_id)
        backend = self.gw.backends.manager(manager_id)
        if action in ("disconnect", "reconnect"):
            result = await call(backend, "POST", "/disconnect", actor, {})
        if action in ("connect", "reconnect"):
            result = await call(backend, "POST", "/connect", actor, {})
        self.gw.hub.record("OPERATOR_ACTION", f"{self.gw.manager_name(manager_id)}: {action} ({actor})",
                           source=manager_id)
        return result or {}
