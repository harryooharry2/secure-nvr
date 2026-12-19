"""E2E fixtures: the running system (`make dev`) and a Chrome that trusts only the UI certificate's key.

TLS stays verified everywhere: the API client trusts only var/pki/ca.pem, and the browser (an isolated
temporary profile) accepts only the exact UI public key via --ignore-certificate-errors-spki-list.
No system or browser-wide trust setting is changed. Tests skip (never pass) when the system is not up.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import ssl
import struct
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from nvrproto.config import Paths, SystemConfig

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / "test-results" / "e2e"


def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.e2e)
    # test_dashboards.py enrolls the 3/2 acceptance topology that the other legacy files need.
    items.sort(key=lambda item: item.path.name != "test_dashboards.py")


@dataclass
class System:
    paths: Paths
    config: SystemConfig
    tls: ssl.SSLContext
    ui_spki: str

    @property
    def base(self) -> str:
        return f"https://127.0.0.1:{self.config.ui_port}"

    @property
    def alt_base(self) -> str:
        return f"https://localhost:{self.config.ui_port}"

    def password(self, username: str) -> str:
        """Latest password written for `username` (the file is append-only; later lines win)."""
        found = None
        for line in (self.paths.secrets_dir / "credentials.txt").read_text().splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[1] == username:
                found = parts[2]
        if found is None:
            raise KeyError(username)
        return found


def ui_spki_pin(cert_path: Path) -> str:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


@pytest.fixture(scope="session")
def system() -> System:
    paths = Paths.default()
    if not paths.config_file.exists():
        pytest.skip("system not initialised: run `make setup`")
    config = SystemConfig.load(paths)
    tls = ssl.create_default_context(cafile=str(paths.ca_cert))
    try:
        httpx.get(f"https://127.0.0.1:{config.ui_port}/v1/ui/config", verify=tls, timeout=3).raise_for_status()
    except httpx.HTTPError:
        pytest.skip("system is not running: run `make dev`")
    return System(paths, config, tls, ui_spki_pin(paths.pki_dir / "ui.pem"))


class Gateway:
    """Gateway API client (one cookie jar; one cookie per dashboard slot)."""

    def __init__(self, system: System, origin: str | None = None) -> None:
        self.system = system
        self.client = httpx.Client(base_url=origin or system.base, verify=system.tls, timeout=30,
                                   headers={"Origin": origin or system.base})
        self.csrf: dict[str, str] = {}

    def login(self, slot: str, username: str) -> dict:
        response = self.client.post("/v1/auth/login", json={"slot": slot, "username": username,
                                                            "password": self.system.password(username)})
        response.raise_for_status()
        session = response.json()
        self.csrf[slot] = session["csrfToken"]
        return session

    def get(self, path: str):
        response = self.client.get(path)
        response.raise_for_status()
        return response.json()

    def send(self, method: str, path: str, slot: str, body=None, key: str | None = None) -> httpx.Response:
        return self.client.request(method, path, json=body if body is not None else {},
                                   headers={"X-CSRF-Token": self.csrf[slot], "Idempotency-Key": key or str(uuid.uuid4())})

    def upload(self, camera_id: str, path: Path, name: str | None = None) -> httpx.Response:
        with path.open("rb") as handle:
            return self.client.post(f"/v1/cameras/{camera_id}/assets",
                                    files={"file": (name or path.name, handle, "video/mp4")},
                                    headers={"X-CSRF-Token": self.csrf["camera"], "Idempotency-Key": str(uuid.uuid4())})

    def close(self) -> None:
        self.client.close()


def wait_for(predicate, timeout: float, interval: float = 0.5, message: str = "condition"):
    """Polls `predicate` until it returns a truthy value; fails the test after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            pytest.fail(f"timed out after {timeout:.0f}s waiting for {message}")
        time.sleep(interval)


ACTIVE_SEND = ("STARTING", "STREAMING")


def sample(system: System, index: int) -> Path:
    return system.paths.var / "samples" / f"camera-{(index - 1) % 3 + 1}.mp4"


def ensure_streaming(system: System, timeout: float = 90) -> list[dict]:
    """Every enrolled camera sends its MP4 input (uploading the sample clip when it has none)."""
    api = Gateway(system)
    try:
        api.login("camera", "camop")
        for camera in api.get("/v1/cameras"):
            if (camera["agent"].get("registration") or {}).get("status") != "ACTIVE":
                continue
            source = camera["source"]
            if source["type"] == "MP4" and camera["agent"].get("sendState") == "STREAMING":
                continue
            if camera["agent"].get("sendState") in ACTIVE_SEND:
                api.send("POST", f"/v1/cameras/{camera['id']}/stop", "camera",
                         {"sourceRevision": source["revision"]}).raise_for_status()
            if source["type"] != "MP4" or source["assetId"] is None:
                asset = api.upload(camera["id"], sample(system, camera["index"]))
                asset.raise_for_status()
                api.send("PUT", f"/v1/cameras/{camera['id']}/source", "camera",
                         {"revision": source["revision"], "type": "MP4", "assetId": asset.json()["assetId"],
                          "loop": True}).raise_for_status()
            revision = api.get(f"/v1/cameras/{camera['id']}")["source"]["revision"]
            api.send("POST", f"/v1/cameras/{camera['id']}/start", "camera",
                     {"sourceRevision": revision}).raise_for_status()

        def all_streaming():
            cameras = api.get("/v1/cameras")
            enrolled = [c for c in cameras if (c["agent"].get("registration") or {}).get("status") == "ACTIVE"]
            return enrolled if enrolled and all(c["agent"].get("sendState") == "STREAMING" for c in enrolled) else None

        return wait_for(all_streaming, timeout, message="every enrolled camera to stream")
    finally:
        api.close()


def ensure_viewer_ready(system: System, username: str, timeout: float = 60) -> dict:
    """Connects an approved Manager to the NVR and waits for READY with every channel delivering."""
    api = Gateway(system)
    try:
        api.login("viewer", username)
        status = api.get("/v1/viewer/status")
        assert status["access"]["status"] == "APPROVED", (username, status["access"])
        if status["connection"] != "READY":
            api.send("POST", "/v1/viewer/connect", "viewer").raise_for_status()
        return wait_for(lambda: (lambda s: s if s["connection"] == "READY" and s["channels"]
                                 and all(c["lastOkMs"] for c in s["channels"]) else None)(
                                     api.get("/v1/viewer/status")), timeout, message=f"{username} READY")
    finally:
        api.close()


def children(system: System) -> dict[str, int]:
    """Supervisor child registry: name ('camera:<id>', 'manager:<id>', 'nvr', 'security') -> pid."""
    return json.loads((system.paths.run_dir / "children.json").read_text())["children"]


@dataclass
class Feed:
    """One dashboard live socket. `read=False` keeps it open without reading (a slow subscriber)."""
    name: str
    username: str
    camera_id: str
    view: str
    read: bool = True
    frames: list[dict] = field(default_factory=list)
    closed: str | None = None

    def media(self, since_ms: int = 0) -> list[dict]:
        return [f for f in self.frames if f["kind"] == "media" and f["receivedMs"] >= since_ms]


class LiveRecorder:
    """Records frame headers (plus a payload digest) of gateway live sockets on a background event loop."""

    def __init__(self, system: System) -> None:
        self.system = system
        self.feeds: list[Feed] = []
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._sessions: dict[str, aiohttp.ClientSession] = {}
        self._tasks: list[asyncio.Task] = []

    def add(self, name: str, username: str, camera_id: str, view: str, read: bool = True) -> Feed:
        feed = Feed(name, username, camera_id, view, read)
        self.feeds.append(feed)
        return feed

    def __enter__(self) -> "LiveRecorder":
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._open(), self._loop).result(60)
        return self

    def __exit__(self, *exc) -> None:
        asyncio.run_coroutine_threadsafe(self._close(), self._loop).result(30)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)

    async def _open(self) -> None:
        base = self.system.base
        tls = self.system.tls
        for feed in self.feeds:
            if feed.username not in self._sessions:
                session = aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), headers={"Origin": base})
                slot = "nvr" if feed.view == "nvr" else "viewer"
                async with session.post(f"{base}/v1/auth/login", ssl=tls, json={
                        "slot": slot, "username": feed.username,
                        "password": self.system.password(feed.username)}) as response:
                    response.raise_for_status()
                self._sessions[feed.username] = session
        opened = []
        for feed in self.feeds:
            url = f"{base.replace('https', 'wss', 1)}/v1/ui/live/{feed.camera_id}?view={feed.view}"
            ws = await self._sessions[feed.username].ws_connect(url, ssl=tls, max_msg_size=32 << 20, autoping=feed.read)
            opened.append((feed, ws))
        self._tasks = [asyncio.create_task(self._read(feed, ws)) for feed, ws in opened]

    async def _read(self, feed: Feed, ws) -> None:
        try:
            if not feed.read:
                await asyncio.Event().wait()
            async for message in ws:
                if message.type != aiohttp.WSMsgType.BINARY:
                    continue
                length = struct.unpack(">I", message.data[:4])[0]
                header = json.loads(message.data[4:4 + length])
                header["receivedMs"] = int(time.time() * 1000)
                header["digest"] = hashlib.sha256(message.data[4 + length:]).hexdigest()
                feed.frames.append(header)
            feed.closed = f"closed {ws.close_code}"
        finally:
            await ws.close()

    async def _close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for session in self._sessions.values():
            await session.close()


@pytest.fixture
def gateway(system):
    client = Gateway(system)
    yield client
    client.close()


@pytest.fixture(scope="session")
def browser(system):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(
            channel="chrome", headless=True,
            args=[f"--ignore-certificate-errors-spki-list={system.ui_spki}", "--autoplay-policy=no-user-gesture-required"])
        yield chrome
        chrome.close()


@pytest.fixture(scope="session")
def artifacts() -> Path:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    return ARTIFACTS
