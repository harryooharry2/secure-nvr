"""Per-instance dashboards (v1.1): one HTTPS origin per Security, NVR, Camera N and Manager N.

Every port serves the same gateway app; the port decides which dashboard (and only that
dashboard) is served, which Origin is accepted and which cookie holds the session. Camera and
Manager ports open when the instance is created and close when it is removed, which also
closes that dashboard's WebSockets and event streams.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from dataclasses import dataclass
from typing import Callable

import uvicorn

from .settings import Settings

log = logging.getLogger("supervisor.instances")

KIND_SLOT = {"security": "security", "nvr": "nvr", "camera": "camera", "manager": "viewer"}
KIND_NAME = {"security": "Security Server", "nvr": "NVR Server", "camera": "Camera", "manager": "NVR Manager"}
LISTENER_START_TIMEOUT_S = 5.0
LISTENER_STOP_TIMEOUT_S = 5.0


def dashboard_key(kind: str, index: int = 0) -> str:
    return kind if kind in ("security", "nvr") else f"{kind}-{index:02d}"


@dataclass(frozen=True)
class Dashboard:
    key: str
    kind: str
    index: int
    instance_id: str | None
    port: int

    @property
    def slot(self) -> str:
        return KIND_SLOT[self.kind]

    @property
    def name(self) -> str:
        base = KIND_NAME[self.kind]
        return f"{base} {self.index:02d}" if self.index else base

    def url(self, host: str) -> str:
        return f"https://{host}:{self.port}/"

    @property
    def origins(self) -> frozenset[str]:
        return frozenset({f"https://localhost:{self.port}", f"https://127.0.0.1:{self.port}"})

    def public(self, host: str) -> dict:
        return {"key": self.key, "kind": self.kind, "index": self.index, "instanceId": self.instance_id,
                "name": self.name, "port": self.port, "url": self.url(host), "slot": self.slot}


class DashboardRegistry:
    """Maps ports to dashboards from the settings and the running topology."""

    def __init__(self, settings: Settings, running: Callable[[str], list[dict]]) -> None:
        self.settings = settings
        self._running = running

    def fixed(self) -> list[Dashboard]:
        s = self.settings
        return [Dashboard("security", "security", 0, None, s.security_port),
                Dashboard("nvr", "nvr", 0, None, s.nvr_port)]

    def instances(self, kind: str) -> list[Dashboard]:
        result = []
        for row in self._running(kind):
            index = row["slot_index"]
            if 1 <= index <= self.settings.limits(kind)[1]:
                result.append(Dashboard(dashboard_key(kind, index), kind, index, row["id"],
                                        self.settings.port_for(kind, index)))
        return result

    def current(self) -> list[Dashboard]:
        return self.fixed() + self.instances("camera") + self.instances("manager")

    def by_port(self, port: int) -> Dashboard | None:
        for dashboard in self.fixed():
            if dashboard.port == port:
                return dashboard
        for kind in ("camera", "manager"):
            index = self.settings.index_for_port(kind, port)
            if index is not None:
                return next((d for d in self.instances(kind) if d.index == index), None)
        return None

    def by_key(self, key: str) -> Dashboard | None:
        return next((d for d in self.current() if d.key == key), None)

    def for_instance(self, kind: str, instance_id: str) -> Dashboard | None:
        return next((d for d in self.instances(kind) if d.instance_id == instance_id), None)

    def is_dashboard_port(self, port: int) -> bool:
        return port in (self.settings.security_port, self.settings.nvr_port) or any(
            self.settings.index_for_port(kind, port) is not None for kind in ("camera", "manager"))


def bind_tcp(host: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
        sock.listen(128)
    except OSError:
        sock.close()
        raise
    sock.set_inheritable(False)
    return sock


def server_config(app, ssl_factory, graceful_s: float) -> uvicorn.Config:
    return uvicorn.Config(app, log_config=None, access_log=False, proxy_headers=False, server_header=False,
                          lifespan="off", ssl_context_factory=ssl_factory, ws_max_size=16 * 1024 * 1024,
                          timeout_graceful_shutdown=graceful_s)


class DashboardListeners:
    """HTTPS listeners (loopback only) for the dashboard ports of the current topology."""

    def __init__(self, app, ssl_context, host: str, registry: DashboardRegistry) -> None:
        self.app = app
        self.ssl_context = ssl_context
        self.host = host
        self.registry = registry
        self._servers: dict[int, tuple[uvicorn.Server, asyncio.Task]] = {}
        self.failures: dict[int, str] = {}
        self._lock = asyncio.Lock()

    def listening(self, port: int) -> bool:
        entry = self._servers.get(port)
        return entry is not None and entry[0].started and not entry[1].done()

    def status(self) -> dict[int, str]:
        result = {port: "LISTENING" if self.listening(port) else "STOPPED" for port in self._servers}
        result.update({port: f"FAILED: {reason}" for port, reason in self.failures.items()})
        return result

    async def reconcile(self) -> None:
        async with self._lock:
            wanted = {d.port: d for d in self.registry.current()}
            for port in [p for p in self._servers if p not in wanted]:
                await self._close(port)
            for port in [p for p in self.failures if p not in wanted]:
                del self.failures[port]
            for port, dashboard in wanted.items():
                if port not in self._servers or self._servers[port][1].done():
                    await self._open(port, dashboard)

    async def _open(self, port: int, dashboard: Dashboard) -> None:
        try:
            sock = bind_tcp(self.host, port)
        except OSError as exc:
            self.failures[port] = exc.strerror or str(exc)
            log.warning("dashboard %s: port %d unavailable (%s)", dashboard.key, port, self.failures[port])
            return
        server = uvicorn.Server(server_config(self.app, lambda _c, _d: self.ssl_context, 1))
        server.capture_signals = contextlib.nullcontext
        task = asyncio.create_task(server.serve(sockets=[sock]), name=f"dashboard-{port}")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + LISTENER_START_TIMEOUT_S
        while not server.started and not task.done() and loop.time() < deadline:
            await asyncio.sleep(0.02)
        if not server.started:
            server.should_exit = True
            await asyncio.gather(task, return_exceptions=True)
            sock.close()
            self.failures[port] = "listener did not start"
            log.warning("dashboard %s: listener on %d did not start", dashboard.key, port)
            return
        self.failures.pop(port, None)
        self._servers[port] = (server, task)
        log.info("dashboard %s listening on https://%s:%d", dashboard.key, self.host, port)

    async def _close(self, port: int) -> None:
        server, task = self._servers.pop(port)
        server.should_exit = True
        try:
            await asyncio.wait_for(asyncio.shield(task), LISTENER_STOP_TIMEOUT_S)
        except asyncio.TimeoutError:
            server.force_exit = True
            await asyncio.gather(task, return_exceptions=True)
        except Exception:  # pragma: no cover - a crashed listener is already gone
            pass
        log.info("dashboard listener on %d closed", port)

    async def close_all(self) -> None:
        async with self._lock:
            for port in list(self._servers):
                await self._close(port)
