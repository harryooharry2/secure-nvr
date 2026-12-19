"""Agent control used by the topology service: start, self-decommission, stop."""

from __future__ import annotations

import asyncio
import logging

from nvrproto.errors import ApiError

from .backends import Backends, UnixBackend
from .procman import ChildSpec, ProcessManager
from .sources import SourceService

log = logging.getLogger("supervisor.runtime")

AGENT_MODULES = {"camera": "camera_agent", "manager": "manager_agent"}
SYSTEM_IDENTITY = {"X-NVR-User": "supervisor", "X-NVR-Roles": "system", "X-NVR-Manager-Id": ""}
READY_TIMEOUT_S = 20.0
DECOMMISSION_TIMEOUT_S = 60.0


async def wait_ready(backend: UnixBackend, timeout_s: float, alive=lambda: True) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while True:
        try:
            status, _ = await backend.call("GET", "/health", SYSTEM_IDENTITY, timeout_s=2.0)
            if status == 200:
                return
        except ApiError:
            pass
        if not alive():
            raise ApiError(503, "AGENT_EXITED", f"{backend.name} exited during startup", retryable=True)
        if asyncio.get_running_loop().time() > deadline:
            raise ApiError(503, "AGENT_TIMEOUT", f"{backend.name} did not become ready", retryable=True)
        await asyncio.sleep(0.2)


class AgentRuntime:
    def __init__(self, procman: ProcessManager, backends: Backends, sources: SourceService,
                 modules: dict[str, str] = AGENT_MODULES) -> None:
        self.procman = procman
        self.backends = backends
        self.sources = sources
        self.modules = modules

    def _backend(self, kind: str, instance_id: str) -> UnixBackend:
        return self.backends.camera(instance_id) if kind == "camera" else self.backends.manager(instance_id)

    async def start_agent(self, kind: str, instance_id: str) -> int | None:
        name = f"{kind}:{instance_id}"
        child = await self.procman.start(ChildSpec(name, self.modules[kind], ["--id", instance_id]))
        await wait_ready(self._backend(kind, instance_id), READY_TIMEOUT_S,
                         alive=lambda: name in self.procman.children and child.state != "EXITED")
        return child.pid

    async def decommission_agent(self, kind: str, instance_id: str) -> None:
        """The agent revokes itself at Security with its own mTLS identity and waits for completion."""
        backend = self._backend(kind, instance_id)
        if f"{kind}:{instance_id}" not in self.procman.children or not backend.path.exists():
            await self.start_agent(kind, instance_id)
        status, payload = await backend.call("POST", "/decommission", SYSTEM_IDENTITY, {},
                                             timeout_s=DECOMMISSION_TIMEOUT_S)
        if status != 200:
            message = (payload or {}).get("message", f"decommission failed with HTTP {status}")
            raise ApiError(503, "DECOMMISSION_FAILED", message, retryable=True)
        log.info("%s %s decommissioned: %s", kind, instance_id, (payload or {}).get("status"))

    async def stop_agent(self, kind: str, instance_id: str) -> None:
        name = f"{kind}:{instance_id}"
        await self.procman.stop(name)
        await self.backends.forget(name)

    async def cleanup_camera(self, camera_id: str) -> None:
        self.sources.remove_camera(camera_id)
