"""System monitor (v1.1): one shared 1 Hz poll of every service for the NVR control center.

The snapshot holds states, counters and short identifiers only. Transitions (registration,
NVR connection, Manager security context, first TESLA-verified fragment, listener failures)
are written to the event log once, when they happen.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING

from nvrproto.errors import ApiError

from .backends import UnixBackend
from .runtime import SYSTEM_IDENTITY

if TYPE_CHECKING:
    from .gateway import Gateway

log = logging.getLogger("supervisor.monitor")

POLL_INTERVAL_S = 1.0
VERIFIED_FRESH_MS = 3000


def now_ms() -> int:
    return time.time_ns() // 1_000_000


async def fetch(backend: UnixBackend, path: str, timeout_s: float = 2.0) -> dict | None:
    try:
        status, payload = await backend.call("GET", path, SYSTEM_IDENTITY, timeout_s=timeout_s)
    except ApiError:
        return None
    return payload if status == 200 and isinstance(payload, dict) else None


def channel_ok(channel: dict, now: int) -> bool:
    last = channel.get("lastOkMs")
    return bool(last) and now - last < VERIFIED_FRESH_MS and channel.get("hmac") == "OK" \
        and channel.get("aead") == "OK"


class SystemMonitor:
    def __init__(self, gw: "Gateway") -> None:
        self.gw = gw
        self.snapshot: dict | None = None
        self._seen: dict[str, object] = {}
        self._task: asyncio.Task | None = None
        self._wake = asyncio.Event()

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="system-monitor")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    def poke(self) -> None:
        self._wake.set()

    async def _run(self) -> None:
        while True:
            try:
                self.snapshot = await self.poll()
            except Exception:  # pragma: no cover - the monitor must keep running
                log.exception("system poll failed")
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), POLL_INTERVAL_S)
            except asyncio.TimeoutError:
                pass

    async def current(self) -> dict:
        if self.snapshot is None:
            self.snapshot = await self.poll()
        return self.snapshot

    async def poll(self) -> dict:
        gw = self.gw
        registry = gw.dashboards
        cameras = registry.instances("camera")
        managers = registry.instances("manager")
        rows = {r["id"]: r for kind in ("camera", "manager") for r in gw.topology.running(kind)}
        results = await asyncio.gather(
            fetch(gw.backends.security, "/health"), fetch(gw.backends.nvr, "/status", 3.0),
            *(fetch(gw.backends.camera(d.instance_id), "/status") for d in cameras),
            *(fetch(gw.backends.manager(d.instance_id), "/status") for d in managers))
        security, nvr = results[0], results[1]
        camera_status = dict(zip((d.instance_id for d in cameras), results[2:2 + len(cameras)]))
        manager_status = dict(zip((d.instance_id for d in managers), results[2 + len(cameras):]))
        now = now_ms()
        host = gw.settings.dashboard_host
        sessions = gw.sessions.active()
        listeners = gw.listeners.status() if gw.listeners else {}
        nvr_channels = {c["cameraId"]: c for c in (nvr or {}).get("channels", [])}

        verifying: dict[str, int] = {}
        manager_rows = []
        for d in managers:
            status = manager_status.get(d.instance_id) or {}
            channels = status.get("channels", [])
            active = [c for c in channels if channel_ok(c, now)]
            for c in active:
                verifying[c["cameraId"]] = verifying.get(c["cameraId"], 0) + 1
            counters = [(name, value) for c in channels for name, value in (c.get("failures") or {}).items()]
            # *_fail counts rejected verification; drops are unverified fragments discarded on purpose
            # (channel reset, new view-key generation, wait-queue limits).
            failures = sum(value for name, value in counters if name.endswith("_fail"))
            dropped = sum(value for name, value in counters if not name.endswith("_fail"))
            boot = status.get("boot") or {}
            manager_rows.append({
                **d.public(host), "instanceStatus": rows.get(d.instance_id, {}).get("status"),
                "listener": listeners.get(d.port, "STOPPED"), "agent": "UP" if status else "DOWN",
                "registration": (status.get("registration") or {}).get("status"),
                "access": (status.get("access") or {}).get("status"), "connection": status.get("connection"),
                "wantConnected": status.get("wantConnected"), "error": status.get("error"),
                "securityContext": "ESTABLISHED" if boot.get("keyReceived") and boot.get("anchorVerified")
                else ("PENDING" if status.get("connection") not in (None, "DISCONNECTED") else "NONE"),
                "keyGeneration": boot.get("g"),
                "subscribedCameras": len(channels), "activeStreams": len(active),
                "fps": round(sum(c.get("fps") or 0 for c in active), 1),
                "bitrateBps": sum(c.get("bitrateBps") or 0 for c in active),
                "decryption": "OK" if active and all(c.get("aead") == "OK" for c in active) else (
                    "FAILING" if any(c.get("aead") not in ("OK", "-", None) for c in channels) else "IDLE"),
                "tesla": "OK" if active and all(c.get("chain") == "OK" and c.get("hmac") == "OK" for c in active)
                else ("FAILING" if failures and not active else "IDLE"),
                "failures": failures, "dropped": dropped, "latencyMs": [c.get("latencyMs") for c in active],
                "sessions": sum(1 for s in sessions if s.dashboard == d.key),
                "process": status.get("process")})

        camera_rows = []
        for d in cameras:
            status = camera_status.get(d.instance_id) or {}
            channel = nvr_channels.get(d.instance_id) or {}
            hub_state = gw.hub.camera_states.get(d.instance_id)
            try:
                source = gw.sources.source(d.instance_id)
            except ApiError:
                source = {"type": None, "revision": None, "asset": None, "videoId": None}
            state = status.get("state") or "IDLE"
            if state == "IDLE" and source.get("type"):
                state = "READY"
            camera_rows.append({
                **d.public(host), "instanceStatus": rows.get(d.instance_id, {}).get("status"),
                "listener": listeners.get(d.port, "STOPPED"), "agent": "UP" if status else "DOWN",
                "registration": (status.get("registration") or {}).get("status"),
                "source": {"type": source.get("type"), "revision": source.get("revision"),
                           "fileName": (source.get("asset") or {}).get("fileName"), "videoId": source.get("videoId"),
                           "loop": source.get("loop")},
                "connection": status.get("connection"), "state": state, "sendState": status.get("sendState"),
                "stateVersion": max(status.get("stateVersion") or 0, (hub_state or {}).get("stateVersion") or 0),
                "transmission": status.get("transmission", "DISABLED"), "presence": status.get("presence"),
                "playback": status.get("playback"), "fps": status.get("fps", 0.0),
                "bitrateBps": status.get("bitrateBps", 0), "sent": status.get("sent", 0),
                "lastFrameSequence": status.get("lastFrameSequence", -1), "error": status.get("error"),
                "encryption": "AES-256-GCM" if status.get("sendState") == "STREAMING" and status.get("keyId")
                else "IDLE",
                "nvr": {"online": channel.get("online", False), "fps": channel.get("fps", 0.0),
                        "bitrateBps": channel.get("bitrateBps", 0), "received": channel.get("received", 0),
                        "tagFailures": channel.get("tagFailures", 0), "rejects": channel.get("rejects", 0)},
                "tesla": "OK" if verifying.get(d.instance_id) else (
                    "PUBLISHING" if channel.get("online") and (nvr or {}).get("chain") else "IDLE"),
                "connectedManagers": verifying.get(d.instance_id, 0),
                "sessions": sum(1 for s in sessions if s.dashboard == d.key),
                "process": status.get("process")})

        dashboards = [{**d.public(host), "listener": listeners.get(d.port, "STOPPED"),
                       "sessions": sum(1 for s in sessions if s.dashboard == d.key)} for d in registry.fixed()]
        snapshot = {
            "ts": now,
            "security": {"status": "UP" if security else "DOWN"},
            "nvr": {"status": "UP" if nvr else "DOWN",
                    "registration": ((nvr or {}).get("registration") or {}).get("status"),
                    "listening": (nvr or {}).get("listening"), "lease": (nvr or {}).get("lease"),
                    "chain": (nvr or {}).get("chain"), "publishing": (nvr or {}).get("publishing"),
                    "keyGeneration": (nvr or {}).get("viewKeyGeneration"), "process": (nvr or {}).get("process")},
            "dashboards": dashboards,
            "cameras": camera_rows,
            "managers": manager_rows,
        }
        snapshot["totals"] = self.totals(snapshot)
        self._transitions(snapshot)
        return snapshot

    @staticmethod
    def totals(snapshot: dict) -> dict:
        cameras, managers = snapshot["cameras"], snapshot["managers"]
        authenticated = sum(1 for d in snapshot["dashboards"] + cameras + managers if d["sessions"])
        return {
            "cameras": len(cameras),
            "camerasConnected": sum(1 for c in cameras if c["connection"] == "CONNECTED"),
            "camerasStreaming": sum(1 for c in cameras if c["state"] == "PLAYING"),
            "camerasPaused": sum(1 for c in cameras if c["state"] == "PAUSED"),
            "managers": len(managers),
            "managersConnected": sum(1 for m in managers if m["connection"] == "READY"),
            "activeStreams": sum(m["activeStreams"] for m in managers),
            "ingestBitrateBps": sum(c["nvr"]["bitrateBps"] for c in cameras),
            "deliveredBitrateBps": sum(m["bitrateBps"] for m in managers),
            "dashboards": len(snapshot["dashboards"]) + len(cameras) + len(managers),
            "dashboardsAuthenticated": authenticated,
        }

    def _changed(self, key: str, value) -> bool:
        previous = self._seen.get(key, ...)
        self._seen[key] = value
        return previous is not ... and previous != value

    def _transitions(self, snapshot: dict) -> None:
        hub = self.gw.hub
        for c in snapshot["cameras"]:
            name = c["name"]
            if self._changed(f"{c['instanceId']}:registration", c["registration"]) and c["registration"] == "ACTIVE":
                hub.record("CAMERA_REGISTERED", f"{name}: 등록 완료 (인증서 발급·소유 증명)", source=c["instanceId"])
            if self._changed(f"{c['instanceId']}:connection", c["connection"]):
                if c["connection"] == "CONNECTED":
                    hub.record("CAMERA_CONNECTED", f"{name}: NVR 연결 (mTLS)", source=c["instanceId"])
            if self._changed(f"{c['instanceId']}:encryption", c["encryption"]) and c["encryption"] != "IDLE":
                hub.record("SECURITY_CONTEXT", f"{name}: 수집 키 수립 (P2 UPKEY, AES-256-GCM)", source=c["instanceId"])
        for m in snapshot["managers"]:
            name, mid = m["name"], m["instanceId"]
            if self._changed(f"{mid}:registration", m["registration"]) and m["registration"] == "ACTIVE":
                hub.record("MANAGER_REGISTERED", f"{name}: 등록 완료", source=mid)
            if self._changed(f"{mid}:access", m["access"]) and m["access"] == "APPROVED":
                hub.record("MANAGER_AUTHORIZED", f"{name}: 시청 권한 승인", source=mid)
            if self._changed(f"{mid}:connection", m["connection"]):
                if m["connection"] == "READY":
                    hub.record("MANAGER_CONNECTED", f"{name}: NVR 연결", source=mid)
                elif m["connection"] == "DISCONNECTED":
                    hub.record("MANAGER_DISCONNECTED", f"{name}: NVR 연결 해제", "warn", source=mid)
            if self._changed(f"{mid}:context", m["securityContext"]) and m["securityContext"] == "ESTABLISHED":
                hub.record("SECURITY_CONTEXT", f"{name}: 보안 컨텍스트 수립 (P3 BOOT, 체인 앵커 검증)", source=mid)
            if self._changed(f"{mid}:tesla", m["tesla"]):
                if m["tesla"] == "OK":
                    hub.record("TESLA_VERIFIED", f"{name}: TESLA 검증 성공 ({m['activeStreams']}개 채널)", source=mid)
                elif m["tesla"] == "FAILING":
                    hub.record("TESLA_FAILED", f"{name}: TESLA 검증 실패", "warn", source=mid)
        for d in snapshot["dashboards"] + snapshot["cameras"] + snapshot["managers"]:
            listener = d.get("listener", "")
            if self._changed(f"{d['key']}:listener", listener) and listener.startswith("FAILED"):
                hub.record("DASHBOARD_LISTENER_FAILED", f"{d['name']}: 포트 {d['port']} 리스너 실패 ({listener[8:]})",
                           "error", source=d["key"])
