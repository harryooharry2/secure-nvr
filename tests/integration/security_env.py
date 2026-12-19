"""Test harness: a real Security Server (TLS 1.3 / mTLS on ephemeral ports) in a temporary root.

Only the key store is in-memory (tests must not touch the user's Keychain); every protocol
step uses the production code and real sockets.
"""

from __future__ import annotations

import asyncio
import dataclasses
import socket
from dataclasses import dataclass, field

from aiohttp import web

from nvrproto.config import Paths, SystemConfig
from nvrproto.enrollment import EnrollmentClient
from nvrproto.keystore import MemoryKeyStore
from nvrproto.tlsctx import peer_identity, server_context
from security_server import bootstrap
from security_server.server import SecurityServer
from supervisor.backends import UnixBackend

APPROVER = {"X-NVR-User": "secadmin", "X-NVR-Roles": "security_approver", "X-NVR-Manager-Id": ""}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_system(root, **overrides) -> tuple[Paths, SystemConfig, MemoryKeyStore]:
    paths = Paths(root)
    keystore = MemoryKeyStore()
    config = bootstrap.initialize(paths, keystore).config
    config = dataclasses.replace(config, enroll_port=free_port(), security_mtls_port=free_port(),
                                 nvr_mtls_port=free_port(), **overrides)
    config.save(paths)
    return paths, config, keystore


@dataclass
class StubNvrReceiver:
    """NVR side of outbox delivery: real mTLS listener that only accepts the Security identity."""
    env: "SecurityEnv"
    fail: bool = False
    received: list = field(default_factory=list)
    peers: list = field(default_factory=list)
    _runner: web.AppRunner | None = None

    async def start(self, identity) -> None:
        async def grant_event(request: web.Request) -> web.Response:
            peer = peer_identity(request.transport.get_extra_info("ssl_object"))
            self.peers.append((peer.role, peer.principal_id) if peer else None)
            if peer is None or peer.role != "security":
                return web.json_response({"code": "FORBIDDEN"}, status=403)
            if self.fail:
                return web.json_response({"code": "UNAVAILABLE"}, status=503)
            body = await request.json()
            duplicate = any(e["eventId"] == body["eventId"] for e in self.received)
            if not duplicate:
                self.received.append(body)
            return web.json_response({"eventId": body["eventId"], "version": body["version"],
                                      "status": "DUPLICATE" if duplicate else "APPLIED"})

        app = web.Application()
        app.router.add_post("/v1/internal/grant-events", grant_event)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        ctx = server_context(identity.cert_pem, identity.private_key, self.env.server.ca_pem,
                             require_client_cert=True, tmp_dir=self.env.paths.tmp_dir)
        await web.TCPSite(self._runner, "127.0.0.1", self.env.config.nvr_mtls_port, ssl_context=ctx).start()

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None


@dataclass
class SecurityEnv:
    paths: Paths
    config: SystemConfig
    keystore: MemoryKeyStore
    server: SecurityServer
    ui: UnixBackend
    clients: list = field(default_factory=list)

    async def ui_call(self, method: str, path: str, body=None, headers=APPROVER):
        return await self.ui.call(method, path, headers, body)

    def client(self, role: str, principal_id: str) -> EnrollmentClient:
        client = EnrollmentClient(self.paths, self.config, self.keystore, role, principal_id)
        self.clients.append(client)
        return client

    async def approve(self, request_id: str, **extra) -> dict:
        status, payload = await self.ui_call("POST", f"/v1/security/registrations/{request_id}/decision",
                                             {"decision": "APPROVE", **extra})
        assert status == 200, payload
        return payload

    async def enroll(self, role: str, principal_id: str) -> EnrollmentClient:
        client = self.client(role, principal_id)
        state = await client.request()
        await self.approve(state["requestId"])
        state = await client.poll()
        assert state["status"] == "ACTIVE", state
        return client

    async def close(self) -> None:
        for client in self.clients:
            await client.close()
        await self.ui.close()
        await self.server.stop()
        self.server.db.close()


async def start_security(root, **overrides) -> SecurityEnv:
    paths, config, keystore = make_system(root, **overrides)
    server = SecurityServer(paths, config, keystore)
    await server.start()
    return SecurityEnv(paths, config, keystore, server, UnixBackend("security", paths.socket("security-ui")))


async def wait_for(predicate, timeout_s: float = 5.0, interval_s: float = 0.05):
    deadline = asyncio.get_running_loop().time() + timeout_s
    while True:
        value = predicate()
        if value:
            return value
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(interval_s)
