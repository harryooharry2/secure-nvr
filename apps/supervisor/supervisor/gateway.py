"""UI gateway (HTTPS, loopback only).

The combined console (127.0.0.1:8443) serves every dashboard slot. v1.1 adds one origin per
dashboard - Security :3000, NVR :3100, Camera N :3200+N, Manager N :3300+N - and each of those
serves only its own dashboard, with its own Origin and its own session cookie.

Every route belongs to one dashboard slot; the slot cookie must hold a session whose account
has that slot's role and, on an instance dashboard, is bound to that instance. State changes
additionally need an allowed Origin, the session's CSRF token and an Idempotency-Key.
Backends are reached over 0600 Unix sockets and re-check the forwarded identity. Viewers are
only ever routed to their own Manager.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

import aiohttp
import psutil
from fastapi import FastAPI, Request, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import HTTPConnection
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocketDisconnect, WebSocketState

from nvrproto.config import Paths, SystemConfig
from nvrproto.errors import ApiError, error_body, unauthorized

from .auth import SLOT_ROLE, Account, AccountStore, Session, SessionStore, cookie_name
from .backends import Backends, UnixBackend, identity_headers
from .control import Preferences, SystemControl
from .demo_access import CREDENTIALS_FILE, DemoAccounts, DemoCredentials, LoginTickets
from .events import CameraEventFeeds, EventHub
from .idempotency import IdempotencyStore
from .instances import Dashboard, DashboardListeners, DashboardRegistry
from .launcher import ChromeLauncher, LauncherError
from .monitor import SystemMonitor
from .orchestrator import DemoController
from .presence import PresenceTracker
from .runtime import SYSTEM_IDENTITY
from .settings import LAYOUTS, Settings
from .sources import MAX_UPLOAD_BYTES, CaptureSessions, SourceService
from .topology import TopologyService

log = logging.getLogger("supervisor.gateway")

SPA_ROUTES = ("/", "/camera", "/nvr", "/manager", "/security")
DASHBOARD_SLOT = {"security": "security", "nvr": "nvr", "camera": "camera", "lab": "lab", "manager": "viewer"}
SSE_INTERVAL_S = 1.0
PRESENCE_CHECK_S = 5.0
UPLOAD_OVERHEAD = 1 << 20
CHUNK = 1 << 20
TICKET_FRAGMENT = "login-ticket"
LOOPBACK = ("127.0.0.1", "::1")
PLAYBACK_ACTIONS = ("play", "pause", "seek", "ended")

BASE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
            "media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'; frame-src 'none'")
PLAYER_CSP = ("default-src 'self'; script-src 'self' https://www.youtube.com https://s.ytimg.com; "
              "style-src 'self'; img-src 'self' data: https://i.ytimg.com; media-src 'self' blob:; "
              "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
              "frame-src https://www.youtube.com https://www.youtube-nocookie.com")
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

Handler = Callable[[Session, dict], Awaitable[tuple[int, Any]]]


@dataclass(frozen=True)
class View:
    """The dashboard a connection arrived on (None: the combined console on 8443)."""
    dashboard: Dashboard | None
    origins: frozenset[str]

    @property
    def key(self) -> str | None:
        return self.dashboard.key if self.dashboard else None

    def cookie(self, slot: str) -> str:
        return cookie_name(slot, self.key)


@dataclass
class Gateway:
    config: SystemConfig
    paths: Paths
    accounts: AccountStore
    sessions: SessionStore
    idempotency: IdempotencyStore
    topology: TopologyService
    sources: SourceService
    captures: CaptureSessions
    backends: Backends
    settings: Settings = field(default_factory=Settings)
    processes: Any = None  # ProcessManager: counts the encoders a Stop Demo must have released
    spki_pin: str | None = None  # UI certificate key pin for the window launcher

    def __post_init__(self) -> None:
        self.dashboards = DashboardRegistry(self.settings, self.topology.running)
        self.hub = EventHub(self.camera_name)
        self.feeds = CameraEventFeeds(self.backends, self.hub)
        self.demo_accounts = DemoAccounts(self.accounts, DemoCredentials(self.paths.secrets_dir / CREDENTIALS_FILE),
                                          self.dashboards)
        self.tickets = LoginTickets(self.settings.ticket_ttl_s)
        self.preferences = Preferences(self.sources.db)
        self.listeners: DashboardListeners | None = None
        self.launcher: ChromeLauncher | None = None
        if self.settings.demo_mode and self.spki_pin:
            self.launcher = ChromeLauncher(self.settings.browser_path, self.spki_pin, self.paths.tmp_dir / "launcher",
                                           self.settings.browser_headless, self.paths.log_dir / "launcher-chrome.log")
        self.monitor = SystemMonitor(self)
        self.presence = PresenceTracker(self)
        self.control = SystemControl(self)
        self.demo = DemoController(self)
        self._reconcile_lock = asyncio.Lock()

    # ------------------------------------------------------------------ names
    def camera_name(self, camera_id: str) -> str:
        dashboard = self.dashboards.for_instance("camera", camera_id)
        return dashboard.name if dashboard else f"Camera {camera_id[:8]}"

    def manager_name(self, manager_id: str) -> str:
        dashboard = self.dashboards.for_instance("manager", manager_id)
        return dashboard.name if dashboard else f"NVR Manager {manager_id[:8]}"

    def agent_backend(self, dashboard: Dashboard) -> UnixBackend:
        if dashboard.kind == "camera":
            return self.backends.camera(dashboard.instance_id)
        return self.backends.manager(dashboard.instance_id)

    # ------------------------------------------------------------------ dashboards and checks
    def view(self, conn: HTTPConnection) -> View:
        server = conn.scope.get("server") or (None, None)
        port = server[1]
        if port is not None and self.dashboards.is_dashboard_port(port):
            dashboard = self.dashboards.by_port(port)
            if dashboard is None:
                raise ApiError(410, "DASHBOARD_GONE", "this dashboard instance no longer exists")
            return View(dashboard, dashboard.origins)
        return View(None, frozenset(self.config.ui_origins))

    def check_origin(self, conn: HTTPConnection) -> None:
        if conn.headers.get("origin") not in self.view(conn).origins:
            raise ApiError(403, "BAD_ORIGIN", "request origin is not allowed")

    def fits(self, view: View, account: Account) -> bool:
        """Whether the account may hold a session on this dashboard (beyond the slot role)."""
        if account.demo and not self.settings.demo_mode:
            return False
        dashboard = view.dashboard
        if dashboard is None or dashboard.kind in ("security", "nvr"):
            return account.scope is None
        if dashboard.kind == "camera":
            return account.scope in (None, dashboard.key)
        return account.manager_id == dashboard.instance_id

    def session(self, conn: HTTPConnection, slot: str) -> Session:
        view = self.view(conn)
        if view.dashboard is not None and view.dashboard.slot != slot:
            raise ApiError(403, "WRONG_DASHBOARD", f"{view.dashboard.name} does not serve this area")
        token = conn.cookies.get(view.cookie(slot))
        session = self.sessions.get(slot, token, view.key)
        if session is None:
            raise unauthorized()
        account = self.accounts.get(session.username)
        if account is None or account.disabled or SLOT_ROLE[slot] not in account.roles or not self.fits(view, account):
            self.sessions.delete(token)
            raise unauthorized("account is disabled")
        return session

    def instance(self, kind: str, instance_id: str) -> None:
        """Path ids become socket names, so only ids of running instances are accepted."""
        if not any(row["id"] == instance_id for row in self.topology.running(kind)):
            raise ApiError(404, "NOT_FOUND", f"unknown {kind}")

    def camera_scope(self, view: View, session: Session, camera_id: str) -> None:
        """A Camera dashboard operates only its own camera; a scoped account only the camera it is bound to."""
        self.instance("camera", camera_id)
        if view.dashboard is not None and view.dashboard.instance_id != camera_id:
            raise ApiError(404, "NOT_FOUND", "unknown camera")
        if session.scope is not None:
            own = self.dashboards.by_key(session.scope)
            if own is None or own.instance_id != camera_id:
                raise ApiError(403, "FORBIDDEN", "this account may only operate its own camera")

    def visible_cameras(self, view: View, session: Session) -> set[str] | None:
        if view.dashboard is not None and view.dashboard.kind == "camera":
            return {view.dashboard.instance_id}
        if session.scope is not None:
            own = self.dashboards.by_key(session.scope)
            return {own.instance_id} if own else set()
        return None

    def own_manager(self, session: Session) -> UnixBackend:
        if not session.manager_id:
            raise ApiError(403, "FORBIDDEN", "viewer account has no Manager")
        self.instance("manager", session.manager_id)
        return self.backends.manager(session.manager_id)

    def require_demo(self) -> None:
        if not self.settings.demo_mode:
            raise ApiError(404, "DEMO_DISABLED", "demo features are off (DEMO_MODE=false)")

    def require_launcher(self) -> ChromeLauncher:
        self.require_demo()
        if self.launcher is None:
            raise ApiError(503, "LAUNCHER_UNAVAILABLE", "the window launcher is not configured")
        return self.launcher

    # ------------------------------------------------------------------ helpers
    async def mutate(self, request: Request, slot: str, handler: Handler) -> JSONResponse:
        self.check_origin(request)
        session = self.session(request, slot)
        if not self.sessions.check_csrf(session, request.headers.get("x-csrf-token")):
            raise ApiError(403, "CSRF", "missing or invalid CSRF token")
        raw = await request.body()
        body = parse_json_object(raw)
        scope = f"{session.username}:{request.method}:{request.url.path}"
        stored = await self.idempotency.run(scope, request.headers.get("idempotency-key"), raw,
                                            lambda: handler(session, body))
        return JSONResponse(stored.body, status_code=stored.status)

    @staticmethod
    async def forward(backend: UnixBackend, method: str, path: str, session: Session, body: Any = None,
                      timeout_s: float = 15.0) -> tuple[int, Any]:
        return await backend.call(method, path, identity_headers(session.username, session.roles,
                                                                 session.manager_id), body, timeout_s)

    async def camera_summary(self, session: Session, camera: dict) -> dict:
        try:
            status, agent = await self.forward(self.backends.camera(camera["id"]), "GET", "/status", session,
                                               timeout_s=2.0)
            if status != 200:
                agent = {"connection": "UNAVAILABLE"}
        except ApiError:
            agent = {"connection": "UNAVAILABLE"}
        dashboard = self.dashboards.for_instance("camera", camera["id"])
        return {"id": camera["id"], "index": camera["index"], "instanceStatus": camera["status"],
                "name": dashboard.name if dashboard else None,
                "source": self.sources.source(camera["id"]), "agent": agent}

    async def cameras(self, session: Session, visible: set[str] | None = None) -> list[dict]:
        rows = [{"id": r["id"], "index": r["slot_index"], "status": r["status"]}
                for r in self.topology.running("camera") if visible is None or r["id"] in visible]
        return list(await asyncio.gather(*(self.camera_summary(session, row) for row in rows)))

    async def agent_streaming(self, session: Session, camera_id: str) -> bool:
        """Transmission is enabled (sending, paused or held): the input cannot change under it."""
        try:
            status, agent = await self.forward(self.backends.camera(camera_id), "GET", "/status", session,
                                               timeout_s=2.0)
        except ApiError:
            return False
        agent = agent or {}
        return status == 200 and (agent.get("transmission") == "ENABLED"
                                  or agent.get("sendState") in ("STARTING", "STREAMING"))

    async def dashboard_state(self, dashboard: str, session: Session, camera_id: str | None, view: View) -> Any:
        if dashboard == "lab":
            return {"topology": self.topology.snapshot(), "jobs": self.topology.jobs(5)}
        if dashboard == "camera":
            if view.dashboard is not None and view.dashboard.kind == "camera":
                camera_id = view.dashboard.instance_id
            if camera_id:
                self.camera_scope(view, session, camera_id)
                row = next(r for r in self.topology.running("camera") if r["id"] == camera_id)
                return {"camera": await self.camera_summary(
                    session, {"id": camera_id, "index": row["slot_index"], "status": row["status"]})}
            return {"cameras": await self.cameras(session, self.visible_cameras(view, session))}
        if dashboard == "nvr":
            return (await self.forward(self.backends.nvr, "GET", "/status", session, timeout_s=3.0))[1]
        if dashboard == "security":
            return (await self.forward(self.backends.security, "GET", "/v1/security/overview", session,
                                       timeout_s=3.0))[1]
        return (await self.forward(self.own_manager(session), "GET", "/status", session, timeout_s=3.0))[1]

    @staticmethod
    def sse_message(dashboard: str, visible: set[str] | None, message: dict) -> str | None:
        """Pushed updates a dashboard may see: stream states, the NVR event log, input changes."""
        channel = message.get("channel")
        if channel == "stream":
            camera_id = message["event"].get("cameraId")
            if dashboard == "security" or (visible is not None and camera_id not in visible):
                return None
            return sse("stream", message["event"])
        if channel in ("log", "log-cleared"):
            return sse(channel, message) if dashboard == "nvr" else None
        if channel == "source":
            if dashboard == "nvr" or (dashboard == "camera" and (visible is None or message["cameraId"] in visible)):
                return sse("source", message)
        return None

    # ------------------------------------------------------------------ topology follow-up
    async def after_topology_change(self) -> None:
        """Dashboards, listeners, event feeds, demo accounts and sessions follow the running topology."""
        async with self._reconcile_lock:
            keys = {d.key for d in self.dashboards.current()}
            revoked = self.sessions.revoke_where(lambda s: s.dashboard is not None and s.dashboard not in keys)
            if revoked:
                log.info("revoked %d session(s) of removed dashboards", revoked)
            if self.listeners is not None:
                await self.listeners.reconcile()
            await self.close_removed_windows()
            camera_ids = [d.instance_id for d in self.dashboards.instances("camera")]
            await self.feeds.reconcile(camera_ids)
            self.presence.forget(set(camera_ids))
            summary = await asyncio.to_thread(self.demo_accounts.sync, self.settings.demo_mode)
            for username in summary["revoke"]:
                self.sessions.revoke_user(username)
            self.monitor.poke()

    async def close_removed_windows(self) -> None:
        if self.launcher is None or not self.launcher.running:
            return
        try:
            closed = await self.launcher.close_removed(set(self.settings.dashboard_ports()), self.dashboards.current(),
                                                       self.settings.dashboard_host)
        except LauncherError as exc:
            log.warning("closing windows of removed dashboards failed: %s", exc)
            return
        if closed:
            self.hub.record("DASHBOARDS_CLOSED", f"제거된 인스턴스의 창 {closed}개를 닫았습니다")

    def encoder_processes(self, camera_ids: list[str]) -> int:
        """FFmpeg processes still owned by these camera agents."""
        if self.processes is None:
            return 0
        count = 0
        for camera_id in camera_ids:
            child = self.processes.children.get(f"camera:{camera_id}")
            pid = child.pid if child is not None else None
            if pid is None:
                continue
            try:
                descendants = psutil.Process(pid).children(recursive=True)
            except psutil.Error:
                continue
            for process in descendants:
                try:
                    if "ffmpeg" in process.name().lower():
                        count += 1
                except psutil.Error:
                    continue
        return count

    # ------------------------------------------------------------------ demo login and windows
    async def issue_tickets(self, dashboards: list[Dashboard]) -> dict[str, str]:
        """Login tickets for launched windows. The demo account's password is verified (scrypt) first."""
        if not (self.settings.demo_mode and self.settings.demo_auto_login):
            return {}
        tickets = {}
        for dashboard in dashboards:
            credentials = self.demo_accounts.credentials_for(dashboard)
            if credentials is None:
                continue
            account = await asyncio.to_thread(self.accounts.authenticate, *credentials)
            if account is None:
                log.warning("demo account for %s did not authenticate; window opens at the login form", dashboard.key)
                continue
            tickets[dashboard.key] = self.tickets.issue(dashboard.key, account.username)
        return tickets

    def launch_targets(self) -> list[Dashboard]:
        """Launch All: Security plus every Camera and Manager (the NVR dashboard is the one in use)."""
        return [d for d in self.dashboards.current() if d.kind != "nvr"]

    def listener_problem(self, dashboard: Dashboard) -> str:
        if self.listeners is None:
            return "dashboard listeners are not running"
        return self.listeners.failures.get(dashboard.port, "dashboard listener is not running")

    async def service_health(self, dashboards: list[Dashboard]) -> dict[str, str]:
        async def check(dashboard: Dashboard) -> str:
            if dashboard.kind == "security":
                backend = self.backends.security
            elif dashboard.kind == "nvr":
                backend = self.backends.nvr
            else:
                backend = self.agent_backend(dashboard)
            try:
                status, _ = await backend.call("GET", "/health", SYSTEM_IDENTITY, timeout_s=2.0)
            except ApiError:
                return "DOWN"
            return "UP" if status == 200 else "DOWN"
        states = await asyncio.gather(*(check(d) for d in dashboards))
        return {d.key: state for d, state in zip(dashboards, states)}

    async def launch_dashboards(self, wanted: list[Dashboard], actor: str) -> dict[str, dict]:
        launcher = self.require_launcher()
        host = self.settings.dashboard_host
        known = self.dashboards.current()
        results: dict[str, dict] = {}
        ready = []
        for dashboard in wanted:
            if self.listeners is None or not self.listeners.listening(dashboard.port):
                results[dashboard.key] = {"result": "UNAVAILABLE", "error": self.listener_problem(dashboard)}
            else:
                ready.append(dashboard)
        services = await self.service_health(ready)
        try:
            existing = {w["key"] for w in await launcher.windows(known, host)}
            signed_in = {s.dashboard for s in self.sessions.active() if s.dashboard}
            tickets = await self.issue_tickets([d for d in ready if d.key not in existing or d.key not in signed_in])
            refresh = {d.key for d in ready if d.key in existing and d.key not in signed_in}
            opened = await launcher.open(
                ready, known, host, lambda d: f"#{TICKET_FRAGMENT}={tickets[d.key]}" if d.key in tickets else None,
                refresh)
        except LauncherError as exc:
            launcher.error = str(exc)
            self.hub.record("LAUNCH_FAILED", f"대시보드 창 열기 실패: {exc}", "error")
            raise ApiError(503, "LAUNCHER_FAILED", str(exc), retryable=True) from exc
        for key, entry in opened.items():
            entry["service"] = services.get(key)
            results[key] = entry
        counts = Counter(entry["result"] for entry in results.values())
        failed = counts["FAILED"] + counts["UNAVAILABLE"]
        down = [key for key, state in services.items() if state != "UP"]
        self.hub.record("DASHBOARDS_LAUNCHED",
                        f"대시보드 창: 새로 {counts['OPENED']}, 기존 {counts['EXISTING'] + counts['RELOADED']}, "
                        f"실패 {failed}" + (f", 서비스 응답 없음: {', '.join(down)}" if down else "") + f" ({actor})",
                        "warn" if failed or down else "info")
        new_targets = {key: e["targetId"] for key, e in results.items() if e["result"] == "OPENED"}
        if new_targets:
            try:
                await self.arrange_windows(self.layout(), None, new_targets)
            except ApiError as exc:
                log.warning("arranging launched windows failed: %s", exc.message)
        return results

    def layout(self) -> str:
        value = self.preferences.get("window_layout", self.settings.window_layout)
        return value if value in LAYOUTS else "auto"

    async def arrange_windows(self, layout: str, screen: dict | None = None,
                              targets: dict[str, str] | None = None) -> list[dict]:
        launcher = self.require_launcher()
        order = self.dashboards.current()
        try:
            return await launcher.arrange(layout, order, order, self.settings.dashboard_host, screen, targets)
        except LauncherError as exc:
            raise ApiError(409, "NO_WINDOWS", str(exc)) from exc

    def launcher_status(self) -> dict:
        if not self.settings.demo_mode:
            return {"available": False, "reason": "DEMO_MODE=false"}
        if self.launcher is None:
            return {"available": False, "reason": "launcher not configured"}
        return self.launcher.public()

    def default_videos(self) -> list[dict]:
        videos = []
        for dashboard in self.dashboards.instances("camera"):
            path = self.settings.video_for(dashboard.index)
            videos.append({"key": dashboard.key, "fileName": path.name, "available": path.is_file()})
        return videos

    async def system_overview(self, events: bool) -> dict:
        topology = self.topology.snapshot()
        result = {
            "monitor": await self.monitor.current(),
            "settings": {**self.settings.public(), "windowLayout": self.layout()},
            "topology": {"revision": topology["revision"], "activeJobId": topology["activeJobId"],
                         "cameraCount": len(topology["cameras"]), "managerCount": len(topology["managers"]),
                         "removing": len(topology["removing"])},
            "demo": self.demo.public(),
            "launcher": self.launcher_status(),
            "videos": self.default_videos(),
        }
        if events:
            result["events"] = self.hub.entries(200)
        return result

    # ------------------------------------------------------------------ lifecycle
    async def start_background(self) -> None:
        await self.after_topology_change()
        self.monitor.start()

    async def close_background(self) -> None:
        await self.demo.wait()
        await self.monitor.stop()
        await self.feeds.close()
        if self.launcher is not None:
            await self.launcher.close()
        if self.listeners is not None:
            await self.listeners.close_all()


def sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


def parse_json_object(raw: bytes) -> dict:
    if not raw:
        return {}
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(422, "INVALID_INPUT", "body must be JSON") from exc
    if not isinstance(body, dict):
        raise ApiError(422, "INVALID_INPUT", "body must be a JSON object")
    return body


def only_fields(body: dict, allowed: set[str]) -> None:
    extra = set(body) - allowed
    if extra:
        raise ApiError(422, "INVALID_INPUT", f"unexpected fields: {sorted(extra)}")


def log_name(username: object) -> str:
    """A login name for the event log (never a password): printable, at most 64 characters."""
    text = username if isinstance(username, str) else ""
    return "".join(ch for ch in text if ch.isprintable())[:64] or "?"


async def relay(browser: WebSocket, upstream: aiohttp.ClientWebSocketResponse, *, browser_binary: bool,
                browser_text: bool) -> None:
    """Pipes messages both ways until either side closes; propagates the upstream close code."""
    async def downstream() -> None:
        async for message in upstream:
            if message.type == aiohttp.WSMsgType.BINARY:
                await browser.send_bytes(message.data)
            elif message.type == aiohttp.WSMsgType.TEXT:
                await browser.send_text(message.data)
            else:
                break

    async def upstream_pump() -> None:
        while True:
            message = await browser.receive()
            if message["type"] == "websocket.disconnect":
                return
            if message.get("bytes") is not None and browser_binary:
                await upstream.send_bytes(message["bytes"])
            elif message.get("text") is not None and browser_text:
                await upstream.send_str(message["text"])

    tasks = [asyncio.create_task(downstream()), asyncio.create_task(upstream_pump())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        code = upstream.close_code if upstream.close_code and upstream.close_code >= 4000 else 1000
        await upstream.close()
        if browser.application_state == WebSocketState.CONNECTED:
            try:
                await browser.close(code=code)
            except (RuntimeError, WebSocketDisconnect):  # the browser may already have gone away
                pass


def create_app(gw: Gateway) -> FastAPI:
    app = FastAPI(title="Secure NVR gateway", docs_url=None, redoc_url=None, openapi_url="/v1/openapi.json")

    # ------------------------------------------------------------------ middleware / errors
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        csp = PLAYER_CSP if request.url.path.startswith("/player/") else BASE_CSP
        response.headers.setdefault("Content-Security-Policy", csp)
        return response

    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError):
        return JSONResponse(exc.body(), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        return JSONResponse(error_body("INVALID_INPUT", "request validation failed"), status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        return JSONResponse(error_body("HTTP_ERROR", str(exc.detail)), status_code=exc.status_code)

    def open_session(view: View, slot: str, account: Account, method: str) -> JSONResponse:
        if not gw.fits(view, account):
            gw.hub.record("LOGIN_FAILED", f"{log_name(account.username)}: 이 대시보드용 계정이 아님", "warn",
                          view.key)
            raise ApiError(403, "FORBIDDEN", "this account cannot open this dashboard")
        try:
            token, session = gw.sessions.create(slot, account, view.key)
        except PermissionError:
            gw.hub.record("LOGIN_FAILED", f"{log_name(account.username)}: 역할 불일치 ({slot})", "warn", view.key)
            raise ApiError(403, "FORBIDDEN", "this account cannot open this dashboard")
        where = view.dashboard.name if view.dashboard else f"console/{slot}"
        gw.hub.record("LOGIN", f"{where}: {account.username} 로그인 ({method})", source=view.key)
        response = JSONResponse(session.public())
        response.set_cookie(view.cookie(slot), token, path="/", secure=True, httponly=True, samesite="strict")
        return response

    # ------------------------------------------------------------------ auth
    @app.post("/v1/auth/login")
    async def login(request: Request):
        view = gw.view(request)
        gw.check_origin(request)
        body = parse_json_object(await request.body())
        only_fields(body, {"slot", "username", "password"})
        slot, username, password = body.get("slot"), body.get("username"), body.get("password")
        if slot not in SLOT_ROLE or not isinstance(username, str) or not isinstance(password, str):
            raise ApiError(422, "INVALID_INPUT", "slot, username and password are required")
        if view.dashboard is not None and view.dashboard.slot != slot:
            raise ApiError(403, "WRONG_DASHBOARD", f"{view.dashboard.name} does not serve this area")
        wait = gw.sessions.locked_for(username)
        if wait > 0:
            raise ApiError(429, "LOCKED", f"too many failed attempts; retry in {int(wait) + 1}s", retryable=True)
        account = await asyncio.to_thread(gw.accounts.authenticate, username, password)
        if account is None:
            gw.sessions.record_failure(username)
            gw.hub.record("LOGIN_FAILED", f"{log_name(username)}: 로그인 실패", "warn", view.key)
            raise unauthorized("invalid username or password")
        gw.sessions.record_success(username)
        return open_session(view, slot, account, "password")

    @app.post("/v1/auth/ticket")
    async def login_ticket(request: Request):
        """Login of a launched dashboard window with its single-use ticket (DEMO_AUTO_LOGIN)."""
        view = gw.view(request)
        gw.check_origin(request)
        if not (gw.settings.demo_mode and gw.settings.demo_auto_login) or view.dashboard is None:
            raise ApiError(404, "NOT_FOUND", "ticket login is not enabled")
        body = parse_json_object(await request.body())
        only_fields(body, {"slot", "ticket"})
        if body.get("slot") != view.dashboard.slot:
            raise ApiError(403, "WRONG_DASHBOARD", f"{view.dashboard.name} does not serve this area")
        username = gw.tickets.redeem(body.get("ticket"), view.dashboard.key)
        account = gw.accounts.get(username) if username else None
        if account is None or account.disabled or not account.demo:
            gw.hub.record("LOGIN_FAILED", f"{view.dashboard.name}: 로그인 티켓 거부 (만료·재사용·다른 대시보드)",
                          "warn", view.key)
            raise unauthorized("invalid or expired login ticket")
        return open_session(view, view.dashboard.slot, account, "ticket")

    @app.get("/v1/demo/autofill")
    async def demo_autofill(request: Request):
        """Demo credentials of this dashboard's own demo account (DEMO_AUTOFILL, loopback, same origin)."""
        view = gw.view(request)
        settings = gw.settings
        if not (settings.demo_mode and settings.demo_autofill) or view.dashboard is None:
            raise ApiError(404, "NOT_FOUND", "autofill is not enabled")
        client = request.client.host if request.client else None
        if client not in LOOPBACK or request.headers.get("x-nvr-autofill") != "1" \
                or request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
            raise ApiError(403, "FORBIDDEN", "autofill is only served to the dashboard itself")
        credentials = gw.demo_accounts.credentials_for(view.dashboard)
        if credentials is None:
            raise ApiError(404, "NOT_FOUND", "no demo account for this dashboard")
        return {"username": credentials[0], "password": credentials[1]}

    @app.post("/v1/auth/logout")
    async def logout(request: Request):
        view = gw.view(request)
        gw.check_origin(request)
        body = parse_json_object(await request.body())
        slot = body.get("slot")
        if slot not in SLOT_ROLE:
            raise ApiError(422, "INVALID_INPUT", "unknown slot")
        session = gw.session(request, slot)
        if not gw.sessions.check_csrf(session, request.headers.get("x-csrf-token")):
            raise ApiError(403, "CSRF", "missing or invalid CSRF token")
        gw.sessions.delete(request.cookies.get(view.cookie(slot)))
        gw.hub.record("LOGOUT", f"{view.dashboard.name if view.dashboard else slot}: {session.username} 로그아웃",
                      source=view.key)
        response = Response(status_code=204)
        response.delete_cookie(view.cookie(slot), path="/", secure=True, httponly=True, samesite="strict")
        return response

    @app.get("/v1/auth/session")
    async def session_info(request: Request, slot: str):
        if slot not in SLOT_ROLE:
            raise ApiError(422, "INVALID_INPUT", "unknown slot")
        try:
            return gw.session(request, slot).public()
        except ApiError:
            return {"authenticated": False}

    @app.get("/v1/instance")
    async def instance_info(request: Request):
        """Which dashboard this origin serves (shown in the title and header before login)."""
        view = gw.view(request)
        settings = gw.settings
        demo = {"mode": settings.demo_mode, "autofill": settings.demo_autofill, "autoLogin": settings.demo_auto_login}
        if view.dashboard is None:
            return {"key": "console", "kind": "console", "index": 0, "instanceId": None, "name": "Secure NVR Console",
                    "port": gw.config.ui_port, "slot": None, "demo": demo}
        return {**view.dashboard.public(settings.dashboard_host), "demo": demo}

    @app.get("/v1/ui/config")
    async def ui_config(request: Request):
        c = gw.config
        return {"nvrId": c.nvr_id, "deltaMs": c.delta_ns // 1_000_000, "d": c.disclosure_delay,
                "L": c.chain_length, "origins": sorted(gw.view(request).origins)}

    # ------------------------------------------------------------------ lab
    @app.get("/v1/lab/topology")
    async def get_topology(request: Request):
        gw.session(request, "lab")
        return gw.topology.snapshot()

    @app.put("/v1/lab/topology")
    async def put_topology(request: Request):
        async def handler(session: Session, body: dict):
            only_fields(body, {"cameraCount", "managerCount", "removeIds", "revision", "dryRun"})
            remove_ids = body.get("removeIds", [])
            if not isinstance(remove_ids, list) or not all(isinstance(x, str) for x in remove_ids):
                raise ApiError(422, "INVALID_INPUT", "removeIds must be a list of ids")
            args = (body.get("cameraCount"), body.get("managerCount"), remove_ids, body.get("revision"))
            if body.get("dryRun", False) is True:
                return 200, {"plan": gw.topology.plan(*args).public()}
            return 202, await gw.topology.apply(*args, actor=session.username)
        return await gw.mutate(request, "lab", handler)

    @app.get("/v1/lab/jobs")
    async def list_jobs(request: Request):
        gw.session(request, "lab")
        return gw.topology.jobs()

    @app.get("/v1/lab/jobs/{job_id}")
    async def get_job(request: Request, job_id: str):
        gw.session(request, "lab")
        return gw.topology.job(job_id, reveal_credentials=True)

    @app.post("/v1/lab/jobs/{job_id}/retry")
    async def retry_job(request: Request, job_id: str):
        async def handler(session: Session, body: dict):
            return 202, await gw.topology.retry(job_id, session.username)
        return await gw.mutate(request, "lab", handler)

    # ------------------------------------------------------------------ cameras
    @app.get("/v1/cameras")
    async def list_cameras(request: Request):
        session = gw.session(request, "camera")
        return await gw.cameras(session, gw.visible_cameras(gw.view(request), session))

    @app.get("/v1/cameras/{camera_id}")
    async def get_camera(request: Request, camera_id: str):
        session = gw.session(request, "camera")
        gw.camera_scope(gw.view(request), session, camera_id)
        row = next(r for r in gw.topology.running("camera") if r["id"] == camera_id)
        return await gw.camera_summary(session, {"id": camera_id, "index": row["slot_index"],
                                                 "status": row["status"]})

    @app.post("/v1/cameras/{camera_id}/enroll")
    async def enroll_camera(request: Request, camera_id: str):
        async def handler(session: Session, body: dict):
            gw.camera_scope(gw.view(request), session, camera_id)
            return await gw.forward(gw.backends.camera(camera_id), "POST", "/enroll", session, {})
        return await gw.mutate(request, "camera", handler)

    @app.post("/v1/cameras/{camera_id}/assets")
    async def upload_asset(request: Request, camera_id: str):
        gw.check_origin(request)
        session = gw.session(request, "camera")
        if not gw.sessions.check_csrf(session, request.headers.get("x-csrf-token")):
            raise ApiError(403, "CSRF", "missing or invalid CSRF token")
        gw.camera_scope(gw.view(request), session, camera_id)
        try:
            length = int(request.headers.get("content-length", ""))
        except ValueError:
            raise ApiError(411, "LENGTH_REQUIRED", "Content-Length is required")
        if length > MAX_UPLOAD_BYTES + UPLOAD_OVERHEAD:
            raise ApiError(413, "TOO_LARGE", "uploads are limited to 1 GiB")

        async def handler(_: Session, __: dict):
            form = await request.form(max_files=1, max_fields=2)
            try:
                upload = form.get("file")
                if not isinstance(upload, UploadFile):
                    raise ApiError(422, "INVALID_MEDIA", "multipart field 'file' is required")
                target = gw.sources.new_upload_path()
                size = await asyncio.to_thread(copy_limited, upload, target)
                return 201, await gw.sources.store_upload(camera_id, upload.filename or "", target, size)
            finally:
                await form.close()

        marker = f"upload:{camera_id}:{length}".encode()
        stored = await gw.idempotency.run(f"{session.username}:POST:{request.url.path}",
                                          request.headers.get("idempotency-key"), marker,
                                          lambda: handler(session, {}))
        return JSONResponse(stored.body, status_code=stored.status)

    @app.get("/v1/cameras/{camera_id}/assets/{asset_id}/preview")
    async def preview_asset(request: Request, camera_id: str, asset_id: str):
        session = gw.session(request, "camera")
        gw.camera_scope(gw.view(request), session, camera_id)
        return FileResponse(gw.sources.asset_path(camera_id, asset_id), media_type="video/mp4")

    @app.put("/v1/cameras/{camera_id}/source")
    async def put_source(request: Request, camera_id: str):
        async def handler(session: Session, body: dict):
            gw.camera_scope(gw.view(request), session, camera_id)
            streaming = await gw.agent_streaming(session, camera_id)
            result = gw.sources.set_source(camera_id, body, streaming)
            gw.captures.discard(camera_id)
            gw.hub.source_changed(camera_id, result)
            return 200, result
        return await gw.mutate(request, "camera", handler)

    @app.post("/v1/cameras/{camera_id}/capture-sessions")
    async def capture_session(request: Request, camera_id: str):
        async def handler(session: Session, body: dict):
            only_fields(body, {"type", "sourceRevision"})
            gw.camera_scope(gw.view(request), session, camera_id)
            source = gw.sources.source(camera_id)
            if body.get("type") != "YOUTUBE" or source["type"] != "YOUTUBE":
                raise ApiError(422, "UNSUPPORTED_TYPE", "capture sessions are only for YouTube input")
            if body.get("sourceRevision") != source["revision"]:
                raise ApiError(409, "REVISION_CONFLICT", f"source revision is {source['revision']}")
            capture_id, capture = gw.captures.issue(camera_id, session.username, session.token_hash,
                                                    source["videoId"], source["revision"])
            return 201, {"captureId": capture_id, "captureHandle": capture.handle,
                         "playerPath": f"/player/{camera_id}?h={capture.handle}",
                         "expiresAt": int(capture.expires_at * 1000)}
        return await gw.mutate(request, "camera", handler)

    @app.get("/v1/player/{handle}")
    async def player_info(request: Request, handle: str):
        session = gw.session(request, "camera")
        capture = gw.captures.by_handle(handle)
        if capture is None or capture.username != session.username:
            raise ApiError(404, "NOT_FOUND", "unknown or expired player handle")
        gw.camera_scope(gw.view(request), session, capture.camera_id)
        return {"cameraId": capture.camera_id, "videoId": capture.video_id}

    @app.post("/v1/cameras/{camera_id}/start")
    async def start_camera(request: Request, camera_id: str):
        async def handler(session: Session, body: dict):
            only_fields(body, {"sourceRevision", "captureId"})
            gw.camera_scope(gw.view(request), session, camera_id)
            source = gw.sources.source(camera_id)
            if body.get("sourceRevision") != source["revision"]:
                raise ApiError(409, "REVISION_CONFLICT", f"source revision is {source['revision']}")
            if source["type"] is None:
                raise ApiError(409, "SOURCE_NOT_READY", "select an input first")
            payload: dict = {"sourceRevision": source["revision"], "type": source["type"]}
            capture = None
            if source["type"] == "MP4":
                if "captureId" in body:
                    raise ApiError(422, "MIXED_FIELDS", "captureId is only valid for YouTube input")
                payload |= {"path": gw.sources.asset_path(camera_id, source["assetId"]).name,
                            "loop": bool(source["loop"]), "durationSec": (source.get("asset") or {}).get("durationSec")}
            else:
                capture = gw.captures.validate(camera_id, body.get("captureId"), session.username,
                                               session.token_hash, source["revision"])
                if capture.started:
                    raise ApiError(403, "CAPTURE_REJECTED", "this capture session was already used")
                # Claimed before awaiting the agent so a parallel start cannot use it as well.
                capture.started = True
                payload |= {"videoId": capture.video_id}
            try:
                status, reply = await gw.forward(gw.backends.camera(camera_id), "POST", "/start", session, payload)
            except ApiError:
                if capture is not None:
                    capture.started = False
                raise
            if capture is not None and status >= 300:
                capture.started = False
            return status, reply
        return await gw.mutate(request, "camera", handler)

    @app.post("/v1/cameras/{camera_id}/stop")
    async def stop_camera(request: Request, camera_id: str):
        async def handler(session: Session, body: dict):
            only_fields(body, {"sourceRevision"})
            gw.camera_scope(gw.view(request), session, camera_id)
            result = await gw.forward(gw.backends.camera(camera_id), "POST", "/stop", session, body)
            gw.captures.discard(camera_id)
            return result
        return await gw.mutate(request, "camera", handler)

    @app.post("/v1/cameras/{camera_id}/playback")
    async def camera_playback(request: Request, camera_id: str):
        """The Camera dashboard's player changed (play/pause/seek/ended): the agent follows it."""
        async def handler(session: Session, body: dict):
            only_fields(body, {"action", "positionSec", "sourceRevision"})
            gw.camera_scope(gw.view(request), session, camera_id)
            if body.get("action") not in PLAYBACK_ACTIONS:
                raise ApiError(422, "INVALID_INPUT", f"action must be one of {list(PLAYBACK_ACTIONS)}")
            source = gw.sources.source(camera_id)
            revision = body.get("sourceRevision")
            if revision is not None and revision != source["revision"]:
                raise ApiError(409, "REVISION_CONFLICT", f"source revision is {source['revision']}")
            payload = dict(body)
            if source["type"] == "MP4" and revision is not None:
                payload |= {"durationSec": (source.get("asset") or {}).get("durationSec"),
                            "loop": bool(source["loop"])}
            return await gw.forward(gw.backends.camera(camera_id), "POST", "/playback", session, payload, 5.0)
        return await gw.mutate(request, "camera", handler)

    @app.websocket("/v1/ui/cameras/{camera_id}/capture")
    async def capture_socket(websocket: WebSocket, camera_id: str):
        try:
            gw.check_origin(websocket)
            session = gw.session(websocket, "camera")
            gw.camera_scope(gw.view(websocket), session, camera_id)
        except ApiError:
            await websocket.close(code=4403)
            return
        await websocket.accept()
        capture = None
        try:
            first = json.loads(await asyncio.wait_for(websocket.receive_text(), 10))
            capture = gw.captures.validate(camera_id, first.get("captureId") if isinstance(first, dict) else None,
                                           session.username, session.token_hash)
            if not capture.started or capture.connected:
                raise ApiError(403, "CAPTURE_REJECTED", "capture not started or already connected")
        except (ApiError, ValueError, KeyError, asyncio.TimeoutError, WebSocketDisconnect):
            await websocket.close(code=4403)
            return
        capture.connected = True
        try:
            upstream = await gw.backends.camera(camera_id).websocket(
                "/capture", identity_headers(session.username, session.roles, session.manager_id))
        except ApiError:
            gw.captures.retire(camera_id, capture)
            await websocket.close(code=1011)
            return
        try:
            # Binary: recorder chunks. Text: player state (pause/resume/ended) in, control requests out.
            await relay(websocket, upstream, browser_binary=True, browser_text=True)
        finally:
            # One share per captureId: sending again needs a new capture session and a new tab approval.
            gw.captures.retire(camera_id, capture)

    @app.websocket("/v1/ui/cameras/{camera_id}/presence")
    async def presence_socket(websocket: WebSocket, camera_id: str):
        """Held open by the Camera NN dashboard; its closing (beyond the grace period) is a closed dashboard."""
        try:
            gw.check_origin(websocket)
            view = gw.view(websocket)
            session = gw.session(websocket, "camera")
            gw.camera_scope(view, session, camera_id)
            if view.dashboard is None:
                raise ApiError(404, "NOT_FOUND", "presence is reported by Camera dashboards only")
        except ApiError:
            await websocket.close(code=4403)
            return
        token = websocket.cookies.get(view.cookie("camera"))
        await websocket.accept()
        await gw.presence.opened(camera_id)
        try:
            while True:
                try:
                    message = await asyncio.wait_for(websocket.receive(), PRESENCE_CHECK_S)
                except asyncio.TimeoutError:
                    if gw.sessions.get("camera", token, view.key) is None:
                        await websocket.close(code=4401)
                        return
                    continue
                if message["type"] == "websocket.disconnect":
                    return
        except WebSocketDisconnect:
            return
        finally:
            gw.presence.closed(camera_id)

    # ------------------------------------------------------------------ NVR
    @app.get("/v1/nvr/status")
    async def nvr_status(request: Request):
        session = gw.session(request, "nvr")
        status, payload = await gw.forward(gw.backends.nvr, "GET", "/status", session)
        return JSONResponse(payload, status_code=status)

    @app.post("/v1/nvr/{action:path}")
    async def nvr_action(request: Request, action: str):
        async def handler(session: Session, body: dict):
            if action not in ("enroll", "rekey") and not action.startswith("channels/"):
                raise ApiError(404, "NOT_FOUND", "unknown NVR action")
            if action.startswith("channels/"):
                parts = action.split("/")
                if len(parts) != 3 or parts[2] != "reconnect":
                    raise ApiError(404, "NOT_FOUND", "unknown NVR action")
                gw.instance("camera", parts[1])
            return await gw.forward(gw.backends.nvr, "POST", f"/{action}", session, body)
        return await gw.mutate(request, "nvr", handler)

    # ------------------------------------------------------------------ NVR control center (v1.1)
    @app.get("/v1/system/overview")
    async def system_overview(request: Request):
        gw.session(request, "nvr")
        return await gw.system_overview(events=True)

    @app.put("/v1/system/config")
    async def system_config(request: Request):
        async def handler(session: Session, body: dict):
            only_fields(body, {"cameraCount", "managerCount", "windowLayout"})
            layout = body.get("windowLayout")
            if layout is not None:
                if layout not in LAYOUTS:
                    raise ApiError(422, "INVALID_INPUT", f"windowLayout must be one of {list(LAYOUTS)}")
            result: dict = {"changed": False, "jobId": None}
            if "cameraCount" in body or "managerCount" in body:
                cameras = body.get("cameraCount", len(gw.topology.running("camera")))
                managers = body.get("managerCount", len(gw.topology.running("manager")))
                result = await gw.control.apply_counts(cameras, managers, session.username)
            if layout is not None and layout != gw.layout():
                gw.preferences.set("window_layout", layout)
                gw.hub.record("CONFIG_APPLIED", f"창 배치: {layout} ({session.username})")
            result["windowLayout"] = gw.layout()
            return (202 if result.get("jobId") else 200), result
        return await gw.mutate(request, "nvr", handler)

    @app.get("/v1/system/demo")
    async def demo_status(request: Request):
        gw.session(request, "nvr")
        return {"run": gw.demo.public(), "busy": gw.demo.busy}

    @app.post("/v1/system/demo/{operation}")
    async def demo_operation(request: Request, operation: str):
        async def handler(session: Session, body: dict):
            gw.require_demo()
            if operation == "start":
                only_fields(body, {"cameraCount", "managerCount", "openWindows"})
                open_windows = body.get("openWindows", True)
                if type(open_windows) is not bool:
                    raise ApiError(422, "INVALID_INPUT", "openWindows must be a boolean")
                for name in ("cameraCount", "managerCount"):
                    if name in body and type(body[name]) is not int:
                        raise ApiError(422, "INVALID_INPUT", f"{name} must be an integer")
                return 202, gw.demo.start(session.username, body.get("cameraCount"), body.get("managerCount"),
                                          open_windows and gw.launcher is not None, None)
            only_fields(body, set())
            if operation == "stop":
                return 202, gw.demo.stop(session.username)
            if operation == "reset":
                return 202, gw.demo.reset(session.username, session.token_hash)
            raise ApiError(404, "NOT_FOUND", "unknown demo operation")
        return await gw.mutate(request, "nvr", handler)

    def dashboards_from(body: dict, default: list[Dashboard]) -> list[Dashboard]:
        keys = body.get("dashboards")
        if keys is None:
            return default
        if not isinstance(keys, list) or not keys or not all(isinstance(k, str) for k in keys):
            raise ApiError(422, "INVALID_INPUT", "dashboards must be a non-empty list of dashboard keys")
        chosen = []
        for key in dict.fromkeys(keys):
            dashboard = gw.dashboards.by_key(key)
            if dashboard is None:
                raise ApiError(422, "UNKNOWN_DASHBOARD", f"no dashboard {key!r} in the current configuration")
            chosen.append(dashboard)
        return chosen

    @app.post("/v1/system/launch")
    async def launch(request: Request):
        async def handler(session: Session, body: dict):
            only_fields(body, {"dashboards"})
            wanted = dashboards_from(body, gw.launch_targets())
            return 200, {"windows": await gw.launch_dashboards(wanted, session.username)}
        return await gw.mutate(request, "nvr", handler)

    @app.post("/v1/system/arrange")
    async def arrange(request: Request):
        async def handler(session: Session, body: dict):
            only_fields(body, {"layout"})
            layout = body.get("layout", gw.layout())
            if layout not in LAYOUTS:
                raise ApiError(422, "INVALID_INPUT", f"layout must be one of {list(LAYOUTS)}")
            return 200, {"layout": layout, "windows": await gw.arrange_windows(layout)}
        return await gw.mutate(request, "nvr", handler)

    @app.get("/v1/system/windows")
    async def list_windows(request: Request):
        gw.session(request, "nvr")
        launcher = gw.require_launcher()
        known = gw.dashboards.current()
        try:
            windows = await launcher.windows(known, gw.settings.dashboard_host)
        except LauncherError as exc:
            raise ApiError(503, "LAUNCHER_FAILED", str(exc)) from exc
        return {"launcher": launcher.public(),
                "windows": [{"key": w["key"], "targetId": w["targetId"], "title": w["title"]} for w in windows]}

    @app.post("/v1/system/windows/{key}/close")
    async def close_window(request: Request, key: str):
        async def handler(session: Session, body: dict):
            launcher = gw.require_launcher()
            if gw.dashboards.by_key(key) is None:
                raise ApiError(422, "UNKNOWN_DASHBOARD", f"no dashboard {key!r} in the current configuration")
            try:
                closed = await launcher.close_window(key, gw.dashboards.current(), gw.settings.dashboard_host)
            except LauncherError as exc:
                raise ApiError(503, "LAUNCHER_FAILED", str(exc)) from exc
            return 200, {"key": key, "closed": closed}
        return await gw.mutate(request, "nvr", handler)

    @app.post("/v1/system/tickets")
    async def window_tickets(request: Request):
        """Fallback without the launcher: ticket URLs the NVR dashboard opens itself (window.open)."""
        async def handler(session: Session, body: dict):
            gw.require_demo()
            only_fields(body, {"dashboards"})
            wanted = dashboards_from(body, gw.launch_targets())
            tickets = await gw.issue_tickets(wanted)
            host = gw.settings.dashboard_host
            return 200, {"windows": {d.key: {"name": d.name, "url": d.url(host) + (
                f"#{TICKET_FRAGMENT}={tickets[d.key]}" if d.key in tickets else "")} for d in wanted}}
        return await gw.mutate(request, "nvr", handler)

    @app.post("/v1/system/cameras/{camera_id}/{action}")
    async def system_camera(request: Request, camera_id: str, action: str):
        async def handler(session: Session, body: dict):
            only_fields(body, set())
            return 200, await gw.control.camera_action(camera_id, action, session.username)
        return await gw.mutate(request, "nvr", handler)

    @app.post("/v1/system/managers/{manager_id}/{action}")
    async def system_manager(request: Request, manager_id: str, action: str):
        async def handler(session: Session, body: dict):
            only_fields(body, set())
            return 200, await gw.control.manager_action(manager_id, action, session.username)
        return await gw.mutate(request, "nvr", handler)

    # ------------------------------------------------------------------ Security
    @app.get("/v1/security/{rest:path}")
    async def security_get(request: Request, rest: str):
        session = gw.session(request, "security")
        path = f"/v1/security/{rest}" + (f"?{request.url.query}" if request.url.query else "")
        status, payload = await gw.forward(gw.backends.security, "GET", path, session)
        return JSONResponse(payload, status_code=status)

    @app.post("/v1/security/{rest:path}")
    async def security_post(request: Request, rest: str):
        async def handler(session: Session, body: dict):
            return await gw.forward(gw.backends.security, "POST", f"/v1/security/{rest}", session, body)
        return await gw.mutate(request, "security", handler)

    @app.post("/v1/access-requests/{request_id}/decision")
    async def access_decision(request: Request, request_id: str):
        async def handler(session: Session, body: dict):
            return await gw.forward(gw.backends.security, "POST", f"/v1/access-requests/{request_id}/decision",
                                    session, body)
        return await gw.mutate(request, "security", handler)

    @app.post("/v1/grants/{grant_id}/revoke")
    async def revoke_grant(request: Request, grant_id: str):
        async def handler(session: Session, body: dict):
            return await gw.forward(gw.backends.security, "POST", f"/v1/grants/{grant_id}/revoke", session, body)
        return await gw.mutate(request, "security", handler)

    @app.get("/v1/grants/{grant_id}")
    async def get_grant(request: Request, grant_id: str):
        session = gw.session(request, "security")
        status, payload = await gw.forward(gw.backends.security, "GET", f"/v1/grants/{grant_id}", session)
        return JSONResponse(payload, status_code=status)

    # ------------------------------------------------------------------ viewer
    @app.get("/v1/viewer/status")
    async def viewer_status(request: Request):
        session = gw.session(request, "viewer")
        status, payload = await gw.forward(gw.own_manager(session), "GET", "/status", session)
        return JSONResponse(payload, status_code=status)

    @app.post("/v1/viewer/{action}")
    async def viewer_action(request: Request, action: str):
        async def handler(session: Session, body: dict):
            if action not in ("enroll", "connect", "disconnect"):
                raise ApiError(404, "NOT_FOUND", "unknown viewer action")
            return await gw.forward(gw.own_manager(session), "POST", f"/{action}", session, {})
        return await gw.mutate(request, "viewer", handler)

    @app.post("/v1/access-requests")
    async def access_request(request: Request):
        async def handler(session: Session, body: dict):
            only_fields(body, {"nvrId"})
            return await gw.forward(gw.own_manager(session), "POST", "/access-request", session, body)
        return await gw.mutate(request, "viewer", handler)

    # ------------------------------------------------------------------ live video
    @app.websocket("/v1/ui/live/{camera_id}")
    async def live_socket(websocket: WebSocket, camera_id: str):
        view = websocket.query_params.get("view")
        try:
            gw.check_origin(websocket)
            if view == "nvr":
                session = gw.session(websocket, "nvr")
                backend = gw.backends.nvr
            elif view == "manager":
                session = gw.session(websocket, "viewer")
                backend = gw.own_manager(session)
            else:
                raise ApiError(422, "INVALID_INPUT", "view must be nvr or manager")
            gw.instance("camera", camera_id)
            upstream = await backend.websocket(f"/live/{camera_id}", identity_headers(
                session.username, session.roles, session.manager_id))
        except ApiError as exc:
            await websocket.close(code=4403 if exc.status in (401, 403, 404, 410, 422) else 1011)
            return
        await websocket.accept()
        await relay(websocket, upstream, browser_binary=False, browser_text=True)

    # ------------------------------------------------------------------ server-sent events
    @app.get("/v1/ui/events")
    async def events(request: Request, dashboard: str, cameraId: str | None = None):
        slot = DASHBOARD_SLOT.get(dashboard)
        if slot is None:
            raise ApiError(422, "INVALID_INPUT", "unknown dashboard")
        view = gw.view(request)
        session = gw.session(request, slot)
        token = request.cookies.get(view.cookie(slot))
        visible = gw.visible_cameras(view, session) if slot == "camera" else None
        if slot == "camera" and cameraId:
            gw.camera_scope(view, session, cameraId)
            visible = {cameraId}

        async def stream():
            """A full state every second; stream states and log entries the moment they happen."""
            queue = gw.hub.subscribe()
            loop = asyncio.get_running_loop()
            next_state = 0.0
            try:
                if dashboard != "security":
                    for event in list(gw.hub.camera_states.values()):
                        current = gw.sse_message(dashboard, visible, {"channel": "stream", "event": event})
                        if current:
                            yield current
                if dashboard == "nvr":
                    yield sse("system", await gw.system_overview(events=True))
                while not await request.is_disconnected():
                    if gw.sessions.get(slot, token, view.key) is None:
                        yield "event: logout\ndata: {}\n\n"
                        return
                    if loop.time() >= next_state:
                        try:
                            state = await gw.dashboard_state(dashboard, session, cameraId, view)
                        except ApiError as exc:
                            state = {"error": exc.body()}
                        yield sse("state", state)
                        if dashboard == "nvr":
                            yield sse("system", await gw.system_overview(events=False))
                        next_state = loop.time() + SSE_INTERVAL_S
                    try:
                        message = await asyncio.wait_for(queue.get(), max(0.05, next_state - loop.time()))
                    except asyncio.TimeoutError:
                        continue
                    pushed = gw.sse_message(dashboard, visible, message)
                    if pushed:
                        yield pushed
            finally:
                gw.hub.unsubscribe(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    # ------------------------------------------------------------------ static UI
    dist = gw.paths.web_dist
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    def index() -> Response:
        page = dist / "index.html"
        if page.is_file():
            return FileResponse(page, media_type="text/html")
        return HTMLResponse("<!doctype html><title>Secure NVR</title><p>UI is not built. Run <code>make setup</code>.",
                            status_code=503)

    for route in SPA_ROUTES:
        app.add_api_route(route, index, methods=["GET"], include_in_schema=False)
    app.add_api_route("/player/{camera_id}", index, methods=["GET"], include_in_schema=False)

    @app.get("/favicon.svg", include_in_schema=False)
    async def favicon():
        icon = dist / "favicon.svg"
        if icon.is_file():
            return FileResponse(icon, media_type="image/svg+xml")
        raise ApiError(404, "NOT_FOUND", "no icon")

    return app


def copy_limited(upload: UploadFile, target: Path) -> int:
    """Copies the spooled upload into a private file, enforcing the 1 GiB limit."""
    size = 0
    upload.file.seek(0)
    with open(target, "xb") as out:
        target.chmod(0o600)
        while True:
            chunk = upload.file.read(CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                out.close()
                target.unlink(missing_ok=True)
                raise ApiError(413, "TOO_LARGE", "uploads are limited to 1 GiB")
            out.write(chunk)
    if size == 0:
        target.unlink(missing_ok=True)
        raise ApiError(422, "INVALID_MEDIA", "empty file")
    return size
