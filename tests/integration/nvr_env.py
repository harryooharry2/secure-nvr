"""Test harness: real Security + NVR + camera and Manager agents (TLS 1.3 / mTLS, real FFmpeg) in one root."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from nvrproto import liveframe
from nvrproto.fmp4 import Fmp4Splitter, Segment
from nvr_server.server import NvrServer
from nvr_server.view import ViewHub
from camera_agent.agent import CameraAgent
from camera_agent.pipeline import mp4_command
from manager_agent.agent import ManagerAgent
from security_env import SecurityEnv, start_security, wait_for
from security_server.server import SecurityServer
from supervisor.backends import UnixBackend

SYSTEM = {"X-NVR-User": "system", "X-NVR-Roles": "system", "X-NVR-Manager-Id": ""}
NVROP = {"X-NVR-User": "nvrop", "X-NVR-Roles": "nvr_operator", "X-NVR-Manager-Id": ""}
CAMOP = {"X-NVR-User": "camop", "X-NVR-Roles": "camera_operator", "X-NVR-Manager-Id": ""}
CLOSE_TIMEOUT_S = 20.0


def viewer_headers(manager_id: str) -> dict:
    return {"X-NVR-User": "viewer", "X-NVR-Roles": "viewer", "X-NVR-Manager-Id": manager_id}


def make_video(path: Path, seconds: float, rate: int = 30, size: str = "1280x720") -> Path:
    """Synthetic H.264 MP4 test input (generated once per session, never a fixture of the system)."""
    subprocess.run([shutil.which("ffmpeg"), "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
                    "-i", f"testsrc2=size={size}:rate={rate}", "-t", str(seconds), "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-preset", "veryfast", str(path)], check=True)
    return path


def encode_segments(video: Path, count: int) -> list[Segment]:
    """Runs the production FFmpeg command once and returns the first `count` segments."""
    command = mp4_command(video)
    paced = command.index("-re")
    del command[paced:paced + 3]
    output = subprocess.run(command, cwd=video.parent, capture_output=True, check=True).stdout
    return Fmp4Splitter().feed(output)[:count]


async def read_frames(ws, count: int, timeout_s: float) -> list[tuple[dict, bytes]]:
    frames = []
    try:
        async with asyncio.timeout(timeout_s):
            while len(frames) < count:
                message = await ws.receive()
                if message.type.name != "BINARY":
                    break
                frames.append(liveframe.decode(message.data))
    finally:
        await ws.close()
    return frames


@dataclass
class Camera:
    agent: CameraAgent
    ui: UnixBackend

    @property
    def id(self) -> str:
        return self.agent.camera_id

    async def call(self, method: str, path: str, body=None, headers=CAMOP):
        return await self.ui.call(method, path, headers, body)

    async def status(self) -> dict:
        status, payload = await self.call("GET", "/status")
        assert status == 200, payload
        return payload


@dataclass
class Manager:
    agent: ManagerAgent
    ui: UnixBackend
    grant_id: str | None = None

    @property
    def id(self) -> str:
        return self.agent.manager_id

    @property
    def link(self):
        return self.agent.link if self.agent.link_running else None

    def ready(self, min_g: int = 0) -> bool:
        link = self.link
        return link is not None and link.state == "READY" and (link.verifier.g or 0) >= min_g

    async def call(self, method: str, path: str, body=None, headers=None):
        return await self.ui.call(method, path, headers or viewer_headers(self.id), body)

    async def status(self) -> dict:
        status, payload = await self.call("GET", "/status")
        assert status == 200, payload
        return payload

    async def live_frames(self, camera_id: str, count: int, timeout_s: float = 10.0) -> list[tuple[dict, bytes]]:
        ws = await self.ui.websocket(f"/live/{camera_id}", viewer_headers(self.id))
        return await read_frames(ws, count, timeout_s)


@dataclass
class Stack:
    sec: SecurityEnv
    nvr: NvrServer
    hub: ViewHub
    nvr_ui: UnixBackend
    cameras: list[Camera] = field(default_factory=list)
    managers: list[Manager] = field(default_factory=list)

    @property
    def paths(self):
        return self.sec.paths

    async def nvr_call(self, method: str, path: str, body=None, headers=NVROP):
        return await self.nvr_ui.call(method, path, headers, body)

    def install_video(self, source: Path, name: str = "test.mp4") -> str:
        target = self.paths.assets_dir / name
        shutil.copyfile(source, target)
        return name

    async def add_camera(self) -> Camera:
        camera_id = str(uuid.uuid4())
        agent = CameraAgent(self.paths, self.sec.config, self.sec.keystore, camera_id)
        await agent.start()
        camera = Camera(agent, UnixBackend("camera", agent.socket_path))
        self.cameras.append(camera)
        status, reply = await camera.call("POST", "/enroll")
        assert status == 202, reply
        await self.sec.approve(reply["registration"]["requestId"], nvrId=self.sec.config.nvr_id)
        agent.runner.wake()
        await wait_for(lambda: agent.enrollment.state().get("status") == "ACTIVE", 10)
        return camera

    async def start_camera(self, camera: Camera, video: str, loop: bool = True) -> None:
        status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": video,
                                                             "loop": loop})
        assert status == 202, reply
        await wait_for(lambda: self.nvr.channels.get(camera.id) is not None and
                       self.nvr.channels.get(camera.id).init is not None, 15)

    async def add_manager(self, approve: bool = True) -> Manager:
        manager_id = str(uuid.uuid4())
        agent = ManagerAgent(self.paths, self.sec.config, self.sec.keystore, manager_id)
        await agent.start()
        manager = Manager(agent, UnixBackend("manager", agent.socket_path))
        self.managers.append(manager)
        status, reply = await manager.call("POST", "/enroll")
        assert status == 202, reply
        await self.sec.approve(reply["registration"]["requestId"])
        agent.runner.wake()
        await wait_for(lambda: agent.enrollment.state().get("status") == "ACTIVE", 10)
        if approve:
            await self.grant(manager)
        return manager

    async def grant(self, manager: Manager) -> dict:
        status, reply = await manager.call("POST", "/access-request")
        assert status == 201 and reply["status"] == "PENDING", reply
        status, decision = await self.sec.ui_call("POST", f"/v1/access-requests/{reply['requestId']}/decision",
                                                  {"decision": "APPROVE", "version": 1})
        assert status == 200, decision
        manager.grant_id = decision["grantId"]
        manager.agent.wake()
        await wait_for(manager.ready, 15)
        return decision

    async def revoke(self, manager: Manager, reason: str = "test revocation") -> dict:
        status, grant = await self.sec.ui_call("GET", f"/v1/grants/{manager.grant_id}")
        assert status == 200, grant
        status, reply = await self.sec.ui_call("POST", f"/v1/grants/{manager.grant_id}/revoke",
                                               {"version": grant["version"], "reason": reason})
        assert status == 202 and reply["status"] == "REVOKING", reply
        return reply

    async def live_frames(self, camera_id: str, count: int, timeout_s: float = 10.0) -> list[tuple[dict, bytes]]:
        ws = await self.nvr_ui.websocket(f"/live/{camera_id}", NVROP)
        return await read_frames(ws, count, timeout_s)

    async def restart_nvr(self) -> None:
        """Emergency restart: same identity and database, new process state (new g, e, T0)."""
        await self.nvr_ui.close()
        await self.nvr.stop()
        self.nvr.db.close()
        self.nvr = NvrServer(self.paths, self.sec.config, self.sec.keystore)
        self.hub = ViewHub(self.nvr)
        self.hub.install()
        await self.nvr.start()
        self.nvr_ui = UnixBackend("nvr", self.paths.socket("nvr-ui"))
        await wait_for(lambda: self.hub.publisher is not None, 10)

    async def stop_security(self) -> None:
        await self.sec.server.stop()
        self.sec.server.db.close()

    async def restore_security(self) -> None:
        server = SecurityServer(self.paths, self.sec.config, self.sec.keystore)
        await server.start()
        self.sec.server = server

    async def close(self) -> None:
        async with asyncio.timeout(CLOSE_TIMEOUT_S):
            for manager in self.managers:
                await manager.ui.close()
                await manager.agent.stop()
            for camera in self.cameras:
                await camera.ui.close()
                await camera.agent.stop()
            await self.nvr_ui.close()
            await self.nvr.stop()
            self.nvr.db.close()
            await self.sec.close()


async def start_stack(root, **overrides) -> Stack:
    sec = await start_security(root, **overrides)
    nvr = NvrServer(sec.paths, sec.config, sec.keystore)
    hub = ViewHub(nvr)
    hub.install()
    await nvr.start()
    nvr_ui = UnixBackend("nvr", sec.paths.socket("nvr-ui"))
    stack = Stack(sec, nvr, hub, nvr_ui)
    status, reply = await stack.nvr_call("POST", "/enroll", headers=SYSTEM)
    assert status == 202, reply
    await sec.approve(reply["registration"]["requestId"])
    nvr._enroll_wake.set()
    await wait_for(lambda: nvr.listening, 10)
    await wait_for(lambda: hub.publisher is not None, 10)
    return stack
