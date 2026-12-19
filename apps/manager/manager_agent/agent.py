"""Manager agent: one process per Manager (own Ed25519 identity, own Keychain item).

Enrolls with Security (P1), requests access to the NVR, and - once a grant is ACTIVE - keeps a
P3/P4 view session whose verified output is relayed to that Manager's dashboard only.
"""

from __future__ import annotations

import asyncio
import os
import logging
import uuid
from pathlib import Path

import aiohttp
from aiohttp import web

from nvrproto import cryptostats, ids
from nvrproto.clock import Clock, SystemClock
from nvrproto.config import Paths, SystemConfig, manager_socket_name
from nvrproto.enrollment import UNREACHABLE, EnrollmentClient, EnrollmentError, EnrollmentRunner
from nvrproto.envelope import KIND_INIT
from nvrproto.errors import ApiError
from nvrproto.keystore import KeyStore
from nvrproto.livequeue import LiveQueue
from nvrproto.metrics import process_usage
from nvrproto.tesla import TeslaParams
from nvrproto.tlsclient import PeerIdentityError
from nvrproto.webutil import (MAX_BODY_BYTES, ROLES_KEY, error_middleware, json_response, roles_middleware,
                              start_unix_site, stream_live)

from .link import ViewLink
from .relay import Relay

log = logging.getLogger("manager.agent")

ALLOWED_ROLES = ("viewer", "system")
ACCESS_POLL_S = 2.0
RETRY_MIN_S = 1.0
RETRY_MAX_S = 30.0
CLOSE_REASONS = {4403: "ACCESS_REVOKED", 4409: "SESSION_REPLACED_OR_REKEY_TIMEOUT", 4422: "PROTOCOL_ERROR",
                 1001: "NVR_SHUTDOWN"}


class ManagerAgent:
    def __init__(self, paths: Paths, config: SystemConfig, keystore: KeyStore, manager_id: str,
                 clock: Clock | None = None) -> None:
        if not ids.is_uuid(manager_id):
            raise ValueError("manager id must be a UUID")
        self.paths = paths
        self.config = config
        self.manager_id = manager_id
        self.short_id = ids.short(manager_id)
        self.clock = clock or SystemClock()
        self.params = TeslaParams(config.delta_ns, config.disclosure_delay, config.chain_length)
        self.enrollment = EnrollmentClient(paths, config, keystore, "manager", manager_id)
        self.runner = EnrollmentRunner(self.enrollment)
        self.relay = Relay(self.clock)
        self.access = {"status": "NONE", "requestId": None, "nvrId": config.nvr_id, "reason": None,
                       "authVersion": None}
        self.access_error: str | None = None
        self.want_connected = True
        self.link: ViewLink | None = None
        self.link_error: str | None = None
        self._link_task: asyncio.Task | None = None
        self._backoff = RETRY_MIN_S
        self._next_attempt = 0.0
        self._stop = asyncio.Event()
        self._wake = asyncio.Event()
        self._runner: web.AppRunner | None = None
        self._tasks: list[asyncio.Task] = []

    @property
    def socket_path(self) -> Path:
        return self.paths.socket(manager_socket_name(self.manager_id))

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        self._runner = web.AppRunner(self.ui_app(), access_log=None)
        await self._runner.setup()
        await start_unix_site(self._runner, self.socket_path)
        self._tasks += [asyncio.create_task(self.runner.run(self._stop)), asyncio.create_task(self._control_loop())]
        log.info("manager %s agent started", self.short_id)

    async def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        await self._stop_link()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._runner is not None:
            await self._runner.cleanup()
        await self.enrollment.close()
        self.socket_path.unlink(missing_ok=True)

    def wake(self) -> None:
        self._wake.set()

    async def _control_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self.refresh_access()
            except EnrollmentError as exc:
                self.access_error = exc.code
            await self._reconcile_link()
            self._wake.clear()
            waiters = [asyncio.create_task(self._stop.wait()), asyncio.create_task(self._wake.wait())]
            await asyncio.wait(waiters, timeout=ACCESS_POLL_S, return_when=asyncio.FIRST_COMPLETED)
            for waiter in waiters:
                waiter.cancel()

    # ------------------------------------------------------------------ access (Security mTLS)
    async def _security_call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        client = self.enrollment.mtls_client("security", self.config.security_id)
        try:
            return await client.request(method, self.config.security_mtls_url() + path, body)
        except (PeerIdentityError, aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise EnrollmentError(UNREACHABLE, "Security Server unreachable") from exc
        finally:
            await client.close()

    async def refresh_access(self) -> None:
        if self.enrollment.identity() is None:
            return
        status, mine = await self._security_call("GET", "/v1/access-requests/mine")
        if status != 200:
            self.access_error = (mine or {}).get("code", f"HTTP_{status}")
            return
        self.access_error = None
        self._apply_access(mine)

    def _apply_access(self, mine: dict) -> None:
        nvr_id = self.config.nvr_id
        grant = next((g for g in mine.get("grants", []) if g.get("nvrId") == nvr_id), None)
        latest = next((r for r in mine.get("requests", []) if r.get("nvr_id") == nvr_id), None)
        if grant is not None and grant["status"] == "ACTIVE":
            status = "APPROVED"
        elif grant is not None and grant["status"] in ("REVOKING", "REVOKED"):
            status = "REVOKED" if latest is None or latest["status"] != "PENDING" else "PENDING"
        elif latest is not None:
            status = latest["status"]
        else:
            status = "NONE"
        self.access = {"status": status, "requestId": latest["request_id"] if latest else None, "nvrId": nvr_id,
                       "reason": latest.get("reason") if latest else None,
                       "authVersion": grant["authVersion"] if grant is not None and status == "APPROVED" else None}

    async def request_access(self) -> dict:
        if self.enrollment.identity() is None:
            raise ApiError(409, "NOT_ENROLLED", "Manager has no active certificate")
        try:
            status, reply = await self._security_call("POST", "/v1/access-requests",
                                                      {"nvrId": self.config.nvr_id, "requestId": str(uuid.uuid4())})
        except EnrollmentError as exc:
            raise ApiError(503, exc.code, str(exc), retryable=True) from exc
        if status not in (200, 201):
            raise ApiError(status if status in (409, 422) else 502, (reply or {}).get("code", "REQUEST_FAILED"),
                           (reply or {}).get("message", "access request rejected"))
        await self.refresh_access()
        self.wake()
        return {"requestId": reply.get("requestId"), "status": reply.get("status")}

    # ------------------------------------------------------------------ view link (NVR mTLS)
    @property
    def link_running(self) -> bool:
        return self._link_task is not None and not self._link_task.done()

    async def _reconcile_link(self) -> None:
        approved = self.access["status"] == "APPROVED" and self.enrollment.identity() is not None
        if self.link_running and (not approved or not self.want_connected):
            await self._stop_link()
        elif not self.link_running and approved and self.want_connected and \
                asyncio.get_running_loop().time() >= self._next_attempt:
            self._link_task = asyncio.create_task(self._run_link())

    async def _run_link(self) -> None:
        identity = self.enrollment.identity()
        client = self.enrollment.mtls_client("nvr", self.config.nvr_id, identity)
        link = ViewLink(client, self.config.nvr_mtls_url(), self.config.nvr_id, self.manager_id, self.params,
                        self.clock, self.access["authVersion"] or 0, self.relay)
        self.link = link
        try:
            await link.run()
            self.link_error = link.error or CLOSE_REASONS.get(link.close_code)
        except aiohttp.WSServerHandshakeError as exc:
            self.link_error = "NOT_AUTHORIZED" if exc.status == 403 else f"NVR_HTTP_{exc.status}"
        except PeerIdentityError:
            self.link_error = "NVR_IDENTITY_MISMATCH"
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as exc:
            self.link_error = f"NVR_UNREACHABLE ({type(exc).__name__})"
        finally:
            await client.close()
            self._backoff = RETRY_MIN_S if link.ever_ready else min(RETRY_MAX_S, self._backoff * 2)
            self._next_attempt = asyncio.get_running_loop().time() + self._backoff
            if self.link_error:
                log.info("manager %s view link ended: %s", self.short_id, self.link_error)
            self.wake()

    async def _stop_link(self) -> None:
        if self.link is not None:
            await self.link.close()
        if self._link_task is not None:
            await asyncio.gather(self._link_task, return_exceptions=True)
        self.relay.reset_all()

    async def connect(self) -> None:
        self.want_connected = True
        self._next_attempt = 0.0
        self.wake()

    async def disconnect(self) -> None:
        self.want_connected = False
        await self._stop_link()

    async def decommission(self) -> dict:
        self.want_connected = False
        await self._stop_link()
        try:
            return await self.enrollment.decommission("manager removed")
        except EnrollmentError as exc:
            raise ApiError(503 if exc.code in (UNREACHABLE, "DECOMMISSION_PENDING") else 409, exc.code, str(exc),
                           retryable=True) from exc

    # ------------------------------------------------------------------ status and API
    def status(self) -> dict:
        link = self.link if self.link_running else None
        verifier = link.verifier if link else None
        channels = []
        for camera_id, relay in sorted(self.relay.channels.items()):
            state = verifier.channels.get(ids.to_bytes(camera_id)) if verifier else None
            stats = dict(state.stats) if state else {}
            fps, bitrate = relay.rate.values()
            channels.append({
                "cameraId": camera_id, "pending": state.pending if state else 0,
                **(state.last_result if state else {"chain": "-", "hmac": "-", "aead": "-"}),
                "latencyMs": _p(relay.display_ms), "authLatencyMs": _p(relay.auth_ms),
                "sendAuthLatencyMs": _p(relay.send_auth_ms),
                "lastOkMs": relay.last_ok_ms, "delivered": relay.delivered, "fps": fps, "bitrateBps": bitrate,
                "failures": {k: v for k, v in stats.items() if k.endswith("_fail") or k in ("dropped", "order_drop")},
                "viewers": len(relay.subscribers), "queueDropped": relay.queue_dropped})
        return {"managerId": self.manager_id, "registration": self.enrollment.public_state(),
                "enrollError": self.runner.error, "access": {**self.access, "error": self.access_error},
                "wantConnected": self.want_connected, "connection": link.state if link else "DISCONNECTED",
                "error": (link.error if link else None) or self.link_error,
                "boot": link.boot_status() if link else None,
                "verifier": {"pending": verifier.pending_count, "pendingBytes": verifier.pending_bytes,
                             "stats": dict(verifier.stats)} if verifier else None,
                "channels": channels, "process": process_usage(), "crypto": cryptostats.snapshot()}

    def ui_app(self) -> web.Application:
        own_id = self.manager_id

        @web.middleware
        async def own_manager_only(request: web.Request, handler):
            roles = request[ROLES_KEY]
            if "system" not in roles and request.path != "/health" and \
                    request.headers.get("X-NVR-Manager-Id") != own_id:
                raise ApiError(403, "FORBIDDEN", "viewers may only use their own Manager")
            return await handler(request)

        app = web.Application(middlewares=[error_middleware, roles_middleware(ALLOWED_ROLES), own_manager_only],
                              client_max_size=MAX_BODY_BYTES)

        async def health(_request: web.Request) -> web.Response:
            return json_response({"status": "ok", "pid": os.getpid(), "managerId": self.manager_id})

        async def status(_request: web.Request) -> web.Response:
            return json_response(self.status())

        async def enroll(_request: web.Request) -> web.Response:
            try:
                state = await self.enrollment.request()
            except EnrollmentError as exc:
                raise ApiError(503 if exc.code == UNREACHABLE else 409, exc.code, str(exc)) from exc
            self.runner.wake()
            return json_response({"registration": state}, 202)

        async def access_request(_request: web.Request) -> web.Response:
            return json_response(await self.request_access(), 201)

        async def connect(_request: web.Request) -> web.Response:
            await self.connect()
            return json_response({"wantConnected": True}, 202)

        async def disconnect(_request: web.Request) -> web.Response:
            await self.disconnect()
            return json_response({"wantConnected": False}, 202)

        async def decommission(_request: web.Request) -> web.Response:
            return json_response(await self.decommission())

        async def live(request: web.Request) -> web.StreamResponse:
            camera_id = request.match_info["camera_id"]
            channel = self.relay.channels.get(camera_id)
            if channel is None:
                raise ApiError(404, "NOT_FOUND", "camera is not in this Manager's authorised channel list")
            queue = LiveQueue()
            if channel.init is not None:
                queue.offer(channel.init, channel.init)
            channel.subscribers.add(queue)

            def header_of(item) -> dict:
                header = {"kind": "init" if item.kind == KIND_INIT else "media",
                          "streamId": ids.to_str(item.stream_id), "seq": item.seq, "captureMs": item.capture_ms,
                          "ptsUs": item.pts_us, "durationUs": item.duration_us, "verifiedMs": item.verified_ms,
                          "authMs": round(item.auth_ms, 2), "sendAuthMs": round(item.send_auth_ms, 2), "q": item.q}
                if item.kind == KIND_INIT:
                    header["codec"] = channel.codec
                else:
                    header["frames"] = item.frames
                return header

            def on_display(values: list[float]) -> None:
                for value in values:
                    channel.display_ms.add(value)

            try:
                return await stream_live(request, queue, header_of, on_display)
            finally:
                channel.subscribers.discard(queue)

        async def reset_stats(_request: web.Request) -> web.Response:
            """Demo reset: zeroes relay counters and latency samples (keys and verifier state are untouched)."""
            for channel in self.relay.channels.values():
                channel.reset_counters()
            return json_response({"reset": True})

        app.router.add_get("/health", health)
        app.router.add_get("/status", status)
        app.router.add_post("/stats/reset", reset_stats)
        app.router.add_post("/enroll", enroll)
        app.router.add_post("/access-request", access_request)
        app.router.add_post("/connect", connect)
        app.router.add_post("/disconnect", disconnect)
        app.router.add_post("/decommission", decommission)
        app.router.add_get("/live/{camera_id}", live)
        return app


def _p(samples) -> dict:
    summary = samples.summary()
    return {"p50": summary["p50"], "p95": summary["p95"]}
