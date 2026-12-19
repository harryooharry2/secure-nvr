"""Builds a real Supervisor gateway (DB, accounts, sessions, topology) for in-process HTTP tests."""

from __future__ import annotations

import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from nvrproto.config import Paths, SystemConfig
from nvrproto.db import Database
from supervisor import auth
from supervisor.auth import AccountStore, SessionStore
from supervisor.backends import Backends
from supervisor.gateway import Gateway, create_app
from supervisor.idempotency import IdempotencyStore
from supervisor.migrations import MIGRATIONS
from supervisor.settings import Settings
from supervisor.sources import CaptureSessions, SourceService
from supervisor.topology import TopologyService

ORIGIN = "https://127.0.0.1:8443"
PASSWORDS = {"lab": "lab-pw", "secadmin": "sec-pw", "nvrop": "nvr-pw", "camop": "cam-pw", "camop2": "cam2-pw"}
ROLES = dict(auth.INITIAL_ACCOUNTS)
LIMITS = {"camera": (1, 8), "manager": (1, 8)}
DEFAULTS = {"camera": 3, "manager": 2}


@dataclass
class RecordingControl:
    """Topology-level agent control that records calls instead of starting processes."""
    started: list = field(default_factory=list)
    decommissioned: list = field(default_factory=list)
    stopped: list = field(default_factory=list)
    fail_start: set = field(default_factory=set)
    on_cleanup: object = None

    async def start_agent(self, kind, instance_id):
        if instance_id in self.fail_start:
            raise RuntimeError("simulated start failure")
        self.started.append((kind, instance_id))
        return None

    async def decommission_agent(self, kind, instance_id):
        self.decommissioned.append((kind, instance_id))

    async def stop_agent(self, kind, instance_id):
        self.stopped.append((kind, instance_id))

    async def cleanup_camera(self, camera_id):
        if self.on_cleanup:
            self.on_cleanup(camera_id)


@dataclass
class SupervisorEnv:
    paths: Paths
    config: SystemConfig
    db: Database
    gateway: Gateway
    control: object

    def client(self) -> "Client":
        return Client(httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(self.gateway)),
                                        base_url=ORIGIN, headers={"Origin": ORIGIN}))

    def close(self) -> None:
        self.db.close()
        shutil.rmtree(self.paths.socket_dir, ignore_errors=True)


def build_env(root: Path, control=None, settings: Settings | None = None) -> SupervisorEnv:
    paths = Paths(root)
    paths.ensure()
    config = SystemConfig(nvr_id=str(uuid.uuid4()), security_id=str(uuid.uuid4()), namespace=str(uuid.uuid4()),
                          ca_fingerprint="00" * 32)
    db = Database(paths.db_dir / "supervisor.db", MIGRATIONS)
    accounts = AccountStore(db)
    for username, password in PASSWORDS.items():
        accounts.create(username, (ROLES[username],), password)
    sessions = SessionStore()
    sources = SourceService(db, paths.assets_dir, paths.tmp_dir)
    control = control or RecordingControl()
    if isinstance(control, RecordingControl):
        control.on_cleanup = sources.remove_camera
    # These suites predate v1.1 and pin their own limits/defaults (the product defaults are 1..16 and 2/2).
    topology = TopologyService(db, accounts, sessions, control, config.namespace,
                               paths.secrets_dir / "credentials.txt", limits=LIMITS, defaults=DEFAULTS)
    gateway = Gateway(config, paths, accounts, sessions, IdempotencyStore(db), topology, sources,
                      CaptureSessions(), Backends(paths), settings=settings or Settings())
    topology.observers.append(gateway.after_topology_change)
    return SupervisorEnv(paths, config, db, gateway, control)


class Client:
    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http
        self.csrf: dict[str, str] = {}

    async def login(self, slot: str, username: str, password: str | None = None) -> httpx.Response:
        response = await self.http.post("/v1/auth/login", json={
            "slot": slot, "username": username, "password": password or PASSWORDS[username]})
        if response.status_code == 200:
            self.csrf[slot] = response.json()["csrfToken"]
        return response

    async def send(self, method: str, path: str, slot: str, body=None, key: str | None = None,
                   csrf: str | None = "auto", **kwargs) -> httpx.Response:
        headers = {"Idempotency-Key": key or str(uuid.uuid4())}
        token = self.csrf.get(slot) if csrf == "auto" else csrf
        if token is not None:
            headers["X-CSRF-Token"] = token
        headers.update(kwargs.pop("headers", {}))
        return await self.http.request(method, path, json=body, headers=headers, **kwargs)

    async def close(self) -> None:
        await self.http.aclose()
