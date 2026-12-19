"""NVR Server process: enrollment, Security sync/lease, P2 ingest listener and dashboard API.

Listeners:
- mTLS 127.0.0.1:9543 (after the NVR itself is enrolled): `/v1/ingest` (assigned cameras),
  `/v1/internal/grant-events` (Security), plus routes registered by the view hub (P3/P4).
- 0600 Unix socket for the gateway: status, enroll, channel reconnect, verified live view.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Awaitable, Callable

import aiohttp
from aiohttp import web

from nvrproto import cryptostats, ids
from nvrproto.cbor import MAX_MESSAGE_BYTES
from nvrproto.clock import Clock, SystemClock
from nvrproto.config import Paths, SystemConfig
from nvrproto.db import Database
from nvrproto.enrollment import POLLING_STATES, EnrollmentClient, EnrollmentError
from nvrproto.envelope import KIND_INIT
from nvrproto.errors import ApiError
from nvrproto.keystore import KeyStore
from nvrproto.livequeue import LiveQueue
from nvrproto.metrics import Samples, process_usage
from nvrproto.timeutil import utc_now
from nvrproto.tlsclient import PeerIdentityError, TlsClient
from nvrproto.tlsctx import load_chain, peer_identity, server_context
from nvrproto.webutil import (MAX_BODY_BYTES, error_middleware, json_response, read_json, roles_middleware,
                              start_unix_site, stream_live)

from .authz import Authorization, SyncFormatError
from .channels import ChannelRegistry
from .ingest import CLOSE_RECONNECT, CLOSE_REPLACED, CLOSE_UNAUTHORIZED, IngestSession
from .migrations import MIGRATIONS

log = logging.getLogger("nvr.server")

UI_SOCKET = "nvr-ui"
OPERATOR_ROLES = ("nvr_operator", "system")
ENROLL_POLL_S = 2.0
MAINTENANCE_S = 60.0
EVENT_KINDS = ("GRANT", "ASSIGNMENT", "CERT_REVOKED")

GrantHook = Callable[[dict], Awaitable[None]]


class NvrServer:
    def __init__(self, paths: Paths, config: SystemConfig, keystore: KeyStore, db: Database | None = None,
                 clock: Clock | None = None) -> None:
        self.paths = paths
        self.config = config
        self.clock = clock or SystemClock()
        self.db = db or Database(paths.db_dir / "nvr.db", MIGRATIONS)
        self.enrollment = EnrollmentClient(paths, config, keystore, "nvr", config.nvr_id)
        self.authz = Authorization(config.nvr_id, config.security_id)
        self.authz.listeners.append(self._on_authz_change)
        self.channels = ChannelRegistry()
        self.sessions: dict[str, IngestSession] = {}
        self.display_latency: dict[str, Samples] = {}
        self.security: TlsClient | None = None
        self.mtls_ssl = None
        self.listening = False
        self.sync_error: str | None = None
        self.enroll_error: str | None = None
        # Extension points used by the view hub (P3/P4 publication to Managers).
        self.grant_hooks: list[GrantHook] = []
        self.mtls_routes: list[Callable[[web.Application], None]] = []
        self.ui_routes: list[Callable[[web.Application], None]] = []
        self.status_providers: dict[str, Callable[[], object]] = {}
        self.start_hooks: list[Callable[[], Awaitable[None]]] = []
        self.stop_hooks: list[Callable[[], Awaitable[None]]] = []
        self._runners: list[web.AppRunner] = []
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self._enroll_wake = asyncio.Event()
        self._sync_lock = asyncio.Lock()
        self._event_lock = asyncio.Lock()

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        ui = web.AppRunner(self.ui_app(), access_log=None)
        await ui.setup()
        self._runners.append(ui)
        await start_unix_site(ui, self.paths.socket(UI_SOCKET))
        self._tasks.append(asyncio.create_task(self._enrollment_loop()))
        log.info("NVR %s started (ui socket %s)", ids.short(ids.to_bytes(self.config.nvr_id)), UI_SOCKET)

    async def stop(self) -> None:
        self._stop.set()
        self._enroll_wake.set()
        for hook in self.stop_hooks:
            await hook()
        for session in list(self.sessions.values()):
            await session.close(1001, "NVR shutting down")
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for runner in reversed(self._runners):
            await runner.cleanup()
        self._runners.clear()
        if self.security is not None:
            await self.security.close()
        await self.enrollment.close()
        self.paths.socket(UI_SOCKET).unlink(missing_ok=True)

    async def _sleep(self, seconds: float, wake: asyncio.Event | None = None) -> None:
        waiters = [asyncio.create_task(self._stop.wait())]
        if wake is not None:
            waiters.append(asyncio.create_task(wake.wait()))
        await asyncio.wait(waiters, timeout=seconds, return_when=asyncio.FIRST_COMPLETED)
        for waiter in waiters:
            waiter.cancel()

    async def _enrollment_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self.enrollment.recover()
                if self.enrollment.identity() is not None:
                    await self.activate()
                    return
                if self.enrollment.state().get("status") in POLLING_STATES:
                    await self.enrollment.poll()
                self.enroll_error = None
            except EnrollmentError as exc:
                self.enroll_error = exc.code
            self._enroll_wake.clear()
            await self._sleep(ENROLL_POLL_S, self._enroll_wake)

    async def activate(self) -> None:
        """Starts the mTLS listener with the NVR's own certificate and begins syncing with Security."""
        identity = self.enrollment.identity()
        assert identity is not None
        ca_pem = self.enrollment.ca_pem
        self.mtls_ssl = server_context(identity.cert_pem, identity.private_key, ca_pem, require_client_cert=True,
                                       tmp_dir=self.paths.tmp_dir)
        self.security = self.enrollment.mtls_client("security", self.config.security_id)
        await self.sync_now()
        runner = web.AppRunner(self.mtls_app(), access_log=None)
        await runner.setup()
        self._runners.append(runner)
        await web.TCPSite(runner, self.config.host, self.config.nvr_mtls_port, ssl_context=self.mtls_ssl).start()
        self.listening = True
        for hook in self.start_hooks:
            await hook()
        self._tasks += [asyncio.create_task(self._sync_loop()), asyncio.create_task(self._maintenance_loop())]
        log.info("NVR mTLS listening on %s:%d", self.config.host, self.config.nvr_mtls_port)

    # ------------------------------------------------------------------ Security sync and lease
    async def sync_now(self) -> bool:
        assert self.security is not None
        async with self._sync_lock:
            try:
                status, payload = await self.security.request(
                    "GET", self.config.security_mtls_url() + "/v1/internal/grants", timeout_s=5.0)
            except (aiohttp.ClientError, OSError, TimeoutError, PeerIdentityError) as exc:
                self.sync_error = f"SECURITY_UNREACHABLE ({type(exc).__name__})"
                return False
            if status != 200 or not isinstance(payload, dict):
                self.sync_error = (payload or {}).get("code", f"HTTP_{status}") if isinstance(payload, dict) \
                    else f"HTTP_{status}"
                return False
            try:
                self.authz.install(payload)
            except SyncFormatError as exc:
                self.sync_error = str(exc)
                return False
            self.sync_error = None
            self.set_state("grant_version", str(self.authz.version))
            return True

    async def report_states(self) -> None:
        if self.security is None or self.authz.snapshot is None:
            return
        now_ms = self.clock.wall_ms()
        camera_ids = set(self.authz.snapshot.cameras) | set(self.channels.channels)
        states = [self.channels.get(c).report(now_ms) for c in sorted(camera_ids)][:64]
        try:
            await self.security.request("POST", self.config.security_mtls_url() + "/v1/internal/camera-states",
                                        {"states": states}, timeout_s=5.0)
        except (aiohttp.ClientError, OSError, TimeoutError, PeerIdentityError):
            pass

    async def _sync_loop(self) -> None:
        while not self._stop.is_set():
            await self._sleep(self.config.lease_renew_seconds)
            if self._stop.is_set():
                return
            await self.sync_now()
            await self.report_states()

    async def _maintenance_loop(self) -> None:
        while not self._stop.is_set():
            await self._sleep(MAINTENANCE_S)
            if self._stop.is_set():
                return
            try:
                await self.renew_if_due()
            except Exception:
                log.exception("NVR maintenance failed")

    async def renew_if_due(self, force: bool = False) -> bool:
        if not force and not self.enrollment.renewal_due():
            assert self.security is not None
            try:
                status, me = await self.security.request(
                    "GET", self.config.security_mtls_url() + "/v1/principals/self", timeout_s=5.0)
            except (aiohttp.ClientError, OSError, TimeoutError, PeerIdentityError):
                return False
            if status != 200 or not me.get("renewalRequested"):
                return False
        if not await self.enrollment.renew():
            return False
        identity = self.enrollment.identity()
        load_chain(self.mtls_ssl, identity.cert_pem, identity.private_key, self.paths.tmp_dir)
        old, self.security = self.security, self.enrollment.mtls_client("security", self.config.security_id)
        await old.close()
        log.info("NVR certificate renewed (serial %s)", identity.serial)
        return True

    def set_state(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO nvr_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET "
                        "value = excluded.value", (key, value))

    def get_state(self, key: str) -> str | None:
        row = self.db.one("SELECT value FROM nvr_state WHERE key = ?", (key,))
        return row["value"] if row else None

    def _on_authz_change(self, _previous, _snapshot) -> None:
        for session in list(self.sessions.values()):
            if not self.authz.camera_allowed(session.identity):
                asyncio.get_running_loop().create_task(
                    session.close(CLOSE_UNAUTHORIZED, "camera authorization revoked"))

    # ------------------------------------------------------------------ grant events from Security
    async def handle_grant_event(self, body: dict) -> dict:
        event_id, version, kind, payload = body.get("eventId"), body.get("version"), body.get("kind"), \
            body.get("payload")
        if not ids.is_uuid(event_id) or type(version) is not int or version < 1 or kind not in EVENT_KINDS or \
                not isinstance(payload, dict) or body.get("nvrId") != self.config.nvr_id:
            raise ApiError(422, "INVALID_INPUT", "malformed grant event")
        async with self._event_lock:
            if self.authz.snapshot is None and not await self.sync_now():
                raise ApiError(503, "NOT_SYNCED", "NVR has no authorization snapshot", retryable=True)
            if self.db.one("SELECT 1 FROM applied_events WHERE event_id = ?", (event_id,)) or \
                    version <= self.authz.version:
                status = "DUPLICATE"
            elif version == self.authz.version + 1:
                try:
                    self.authz.apply_event(version, kind, payload)
                except (KeyError, TypeError, SyncFormatError) as exc:
                    raise ApiError(422, "INVALID_INPUT", f"bad event payload: {exc}") from exc
                status = "APPLIED"
            else:
                if not await self.sync_now() or self.authz.version < version:
                    raise ApiError(503, "RESYNC_FAILED", "version gap could not be resolved", retryable=True)
                status = "RESYNCED"
            self.db.execute("INSERT OR IGNORE INTO applied_events (event_id, version, status, applied_at) "
                            "VALUES (?, ?, ?, ?)", (event_id, version, status, utc_now()))
            self.set_state("grant_version", str(self.authz.version))
        if kind == "GRANT":
            self._tasks.append(asyncio.create_task(self._complete_grant_event(body)))
        return {"eventId": event_id, "version": version, "status": status}

    async def _complete_grant_event(self, event: dict) -> None:
        """Runs the view-key changes for a grant change, then reports completion to Security.

        Also runs for DUPLICATE: the periodic sync may install the version before the push arrives, and only
        this path rotates for a new member and completes the revocation. The hooks are idempotent per version.
        """
        for hook in self.grant_hooks:
            await hook(event)
        generation = self.status_providers.get("viewKeyGeneration", lambda: None)()
        url = self.config.security_mtls_url() + f"/v1/internal/grant-events/{event['eventId']}/applied"
        attempt = 0
        while not self._stop.is_set():
            try:
                status, _ = await self.security.request("POST", url, {"version": event["version"],
                                                                      "viewKeyGeneration": generation})
                if status in (200, 404, 409):
                    return
            except (aiohttp.ClientError, OSError, TimeoutError, PeerIdentityError):
                pass
            await self._sleep(min(30.0, 0.5 * 2 ** min(attempt, 6)))
            attempt += 1

    # ------------------------------------------------------------------ mTLS listener
    def mtls_app(self) -> web.Application:
        app = web.Application(middlewares=[error_middleware], client_max_size=MAX_BODY_BYTES)

        async def peer_of(request: web.Request):
            return peer_identity(request.transport.get_extra_info("ssl_object") if request.transport else None)

        async def grant_events(request: web.Request) -> web.Response:
            identity = await peer_of(request)
            if not self.authz.security_allowed(identity):
                await self.sync_now()
                if not self.authz.security_allowed(identity):
                    raise ApiError(403, "FORBIDDEN", "only the Security Server may deliver grant events")
            return json_response(await self.handle_grant_event(await read_json(request)))

        async def ingest(request: web.Request) -> web.StreamResponse:
            identity = await peer_of(request)
            if not self.authz.camera_allowed(identity):
                await self.sync_now()
                if not self.authz.camera_allowed(identity):
                    raise ApiError(403, "FORBIDDEN", "camera is not assigned to this NVR or not active")
            ws = web.WebSocketResponse(max_msg_size=MAX_MESSAGE_BYTES + 1024, heartbeat=10)
            await ws.prepare(request)
            camera_id = identity.principal_id
            previous = self.sessions.get(camera_id)
            if previous is not None:
                await previous.close(CLOSE_REPLACED, "replaced by a new connection")
            session = IngestSession(ws, identity, self.config.nvr_id, self.channels.get(camera_id), self.channels,
                                    self.clock)
            self.sessions[camera_id] = session
            try:
                await session.run()
            finally:
                if self.sessions.get(camera_id) is session:
                    del self.sessions[camera_id]
            return ws

        app.router.add_post("/v1/internal/grant-events", grant_events)
        app.router.add_get("/v1/ingest", ingest)
        for register in self.mtls_routes:
            register(app)
        return app

    # ------------------------------------------------------------------ dashboard API (Unix socket)
    def status(self) -> dict:
        now_ms = self.clock.wall_ms()
        camera_ids = set(self.channels.channels) | (set(self.authz.snapshot.cameras) if self.authz.snapshot else set())
        channels = []
        for camera_id in sorted(camera_ids):
            entry = self.channels.get(camera_id).public(now_ms)
            entry["assigned"] = bool(self.authz.snapshot and camera_id in self.authz.snapshot.cameras)
            latency = self.display_latency.get(camera_id)
            entry["displayLatencyMs"] = latency.summary() if latency else None
            channels.append(entry)
        result = {
            "nvrId": self.config.nvr_id,
            "registration": self.enrollment.public_state(),
            "enrollError": self.enroll_error,
            "listening": self.listening,
            "lease": {"valid": self.authz.lease_valid(), "expiresInMs": self.authz.lease_remaining_ms(),
                      "syncError": self.sync_error},
            "grantVersion": self.authz.version,
            "channels": channels,
            "serverTimeMs": now_ms,
            "process": process_usage(),
            "crypto": cryptostats.snapshot(),
        }
        for name, provider in self.status_providers.items():
            result[name] = provider()
        return result

    def ui_app(self) -> web.Application:
        app = web.Application(middlewares=[error_middleware, roles_middleware(OPERATOR_ROLES)],
                              client_max_size=MAX_BODY_BYTES)

        async def health(_request: web.Request) -> web.Response:
            return json_response({"status": "ok", "pid": os.getpid(), "listening": self.listening})

        async def status(_request: web.Request) -> web.Response:
            return json_response(self.status())

        async def enroll(_request: web.Request) -> web.Response:
            try:
                state = await self.enrollment.request()
            except EnrollmentError as exc:
                raise ApiError(409 if exc.code != "SECURITY_UNREACHABLE" else 503, exc.code, str(exc)) from exc
            self._enroll_wake.set()
            return json_response({"registration": state}, 202)

        async def reconnect(request: web.Request) -> web.Response:
            camera_id = request.match_info["camera_id"]
            session = self.sessions.get(camera_id)
            if session is None:
                raise ApiError(409, "NOT_CONNECTED", "camera is not connected")
            await session.close(CLOSE_RECONNECT, "reconnect requested by NVR operator")
            return json_response({"cameraId": camera_id, "reconnecting": True})

        async def live(request: web.Request) -> web.StreamResponse:
            camera_id = request.match_info["camera_id"]
            if not ids.is_uuid(camera_id):
                raise ApiError(404, "NOT_FOUND", "unknown camera")
            return await self.serve_live(request, camera_id)

        async def reset_stats(_request: web.Request) -> web.Response:
            """Demo reset: zeroes the per-channel counters and latency samples (no stream or key is touched)."""
            for channel in self.channels.channels.values():
                channel.reset_counters()
            self.display_latency.clear()
            return json_response({"reset": True})

        app.router.add_get("/health", health)
        app.router.add_get("/status", status)
        app.router.add_post("/enroll", enroll)
        app.router.add_post("/channels/{camera_id}/reconnect", reconnect)
        app.router.add_post("/stats/reset", reset_stats)
        app.router.add_get("/live/{camera_id}", live)
        for register in self.ui_routes:
            register(app)
        return app

    async def serve_live(self, request: web.Request, camera_id: str) -> web.StreamResponse:
        """NVR operator view: P2-verified fragments only (no TESLA wait on the NVR side)."""
        channel = self.channels.get(camera_id)
        queue = LiveQueue()
        if channel.init is not None:
            queue.offer(channel.init, channel.init)
        channel.subscribers.add(queue)
        latency = self.display_latency.setdefault(camera_id, Samples())

        def header_of(segment) -> dict:
            header = {"kind": "init" if segment.kind == KIND_INIT else "media",
                      "streamId": ids.to_str(segment.stream_id), "seq": segment.seq,
                      "captureMs": segment.capture_ms, "ptsUs": segment.pts_us,
                      "durationUs": segment.duration_us, "verifiedMs": segment.verified_ms}
            if segment.kind == KIND_INIT:
                header["codec"] = channel.codec
            else:
                header["frames"] = segment.samples
            return header

        def on_display(values: list[float]) -> None:
            for value in values:
                latency.add(value)

        try:
            return await stream_live(request, queue, header_of, on_display)
        finally:
            channel.subscribers.discard(queue)
