"""Security Server listeners.

- Enrollment API: TLS 1.3 with server authentication only (127.0.0.1:9443).
- Internal API: mTLS (127.0.0.1:9444); every request re-checks the client certificate's
  serial, fingerprint and principal status in the registry, so revocation is immediate.
- Dashboard API: 0600 Unix socket used only by the Supervisor gateway, which forwards
  the authenticated user's identity headers.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

from aiohttp import web

from nvrproto import pki
from nvrproto.config import Paths, SystemConfig
from nvrproto.db import Database
from nvrproto.errors import ApiError
from nvrproto.keystore import KeyStore
from nvrproto.tlsclient import TlsClient
from nvrproto.tlsctx import load_chain, peer_identity, server_context
from nvrproto.webutil import (MAX_BODY_BYTES, USER_KEY, Handler, error_middleware, json_response, read_json,
                              roles_middleware, start_unix_site)

from . import bootstrap
from .migrations import MIGRATIONS
from .outbox import OutboxDispatcher
from .registry import Peer, Registry

log = logging.getLogger("security.server")

MAINTENANCE_INTERVAL_S = 60.0
APPROVER_ROLE = "security_approver"
UI_SOCKET = "security-ui"

PEER_KEY = web.RequestKey("peer", Peer)


class SecurityServer:
    def __init__(self, paths: Paths, config: SystemConfig, keystore: KeyStore, db: Database | None = None) -> None:
        self.paths = paths
        self.config = config
        self.keystore = keystore
        ca_key, self.ca_cert = bootstrap.load_ca(paths, keystore, config)
        self._ca_key = ca_key
        self.ca_pem = pki.cert_pem(self.ca_cert)
        self.db = db or Database(paths.db_dir / "security.db", MIGRATIONS)
        self.registry = Registry(self.db, config, ca_key, self.ca_cert)
        cert, key = bootstrap.ensure_security_identity(paths, keystore, config, ca_key, self.ca_cert)
        self.cert = cert
        self.registry.register_self(cert)
        cert_pem = pki.cert_pem(cert)
        self.enroll_ssl = server_context(cert_pem, key, None, require_client_cert=False, tmp_dir=paths.tmp_dir)
        self.mtls_ssl = server_context(cert_pem, key, self.ca_pem, require_client_cert=True, tmp_dir=paths.tmp_dir)
        self.nvr_client = TlsClient(self.ca_pem, "nvr", config.nvr_id, cert_pem, key, paths.tmp_dir)
        del key
        self.dispatcher = OutboxDispatcher(self.registry, self.nvr_client, config.nvr_mtls_url())
        self._runners: list[web.AppRunner] = []
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        self.registry.maintenance()
        enroll = web.AppRunner(self.enrollment_app(), access_log=None)
        mtls = web.AppRunner(self.internal_app(), access_log=None)
        ui = web.AppRunner(self.ui_app(), access_log=None)
        for runner in (enroll, mtls, ui):
            await runner.setup()
            self._runners.append(runner)
        await web.TCPSite(enroll, self.config.host, self.config.enroll_port, ssl_context=self.enroll_ssl).start()
        await web.TCPSite(mtls, self.config.host, self.config.security_mtls_port, ssl_context=self.mtls_ssl).start()
        socket_path = self.paths.socket(UI_SOCKET)
        await start_unix_site(ui, socket_path)
        self._tasks = [asyncio.create_task(self.dispatcher.run(self._stop)),
                       asyncio.create_task(self._maintenance_loop())]
        log.info("Security listening: enroll %s:%d, mTLS %s:%d, ui %s", self.config.host, self.config.enroll_port,
                 self.config.host, self.config.security_mtls_port, socket_path.name)

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for runner in reversed(self._runners):
            await runner.cleanup()
        self._runners.clear()
        await self.nvr_client.close()
        self.paths.socket(UI_SOCKET).unlink(missing_ok=True)

    async def _maintenance_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), MAINTENANCE_INTERVAL_S)
                return
            except asyncio.TimeoutError:
                pass
            try:
                self.registry.maintenance()
                self.refresh_identity()
            except Exception:
                log.exception("maintenance failed")

    def refresh_identity(self) -> bool:
        """Re-issues Security's own certificate near expiry and swaps it into the live TLS contexts."""
        cert, key = bootstrap.ensure_security_identity(self.paths, self.keystore, self.config, self._ca_key,
                                                       self.ca_cert)
        if pki.serial_hex(cert) == pki.serial_hex(self.cert):
            return False
        cert_pem = pki.cert_pem(cert)
        for ctx in (self.enroll_ssl, self.mtls_ssl, self.nvr_client.ssl):
            load_chain(ctx, cert_pem, key, self.paths.tmp_dir)
        self.cert = cert
        self.registry.register_self(cert)
        log.info("Security certificate renewed (serial %s)", pki.serial_hex(cert))
        return True

    def _after_mutation(self, response: web.StreamResponse) -> web.StreamResponse:
        if response.status < 400:
            self.dispatcher.kick()
        return response

    # ------------------------------------------------------------------ enrollment API (TLS)
    def enrollment_app(self) -> web.Application:
        app = web.Application(middlewares=[error_middleware], client_max_size=MAX_BODY_BYTES)
        reg = self.registry

        async def create_request(request: web.Request) -> web.Response:
            return json_response(reg.create_enrollment_request(await read_json(request)), 201)

        async def poll_request(request: web.Request) -> web.Response:
            return json_response(reg.poll_enrollment(request.match_info["request_id"],
                                                     request.headers.get("X-Poll-Secret")))

        async def cancel_request(request: web.Request) -> web.Response:
            return json_response(reg.cancel_enrollment(request.match_info["request_id"],
                                                       request.headers.get("X-Poll-Secret")))

        async def enroll(request: web.Request) -> web.Response:
            return json_response(reg.enroll(await read_json(request)))

        async def proof(request: web.Request) -> web.Response:
            return json_response(reg.complete_proof(request.match_info["request_id"], await read_json(request)))

        app.router.add_post("/v1/enrollment-requests", create_request)
        app.router.add_get("/v1/enrollment-requests/{request_id}", poll_request)
        app.router.add_delete("/v1/enrollment-requests/{request_id}", cancel_request)
        app.router.add_post("/v1/enrollments", enroll)
        app.router.add_post("/v1/enrollments/{request_id}/proof", proof)
        return app

    # ------------------------------------------------------------------ internal API (mTLS)
    def internal_app(self) -> web.Application:
        reg = self.registry
        decommission_path = "/v1/principals/self/decommission"

        @web.middleware
        async def peer_middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
            ssl_object = request.transport.get_extra_info("ssl_object") if request.transport else None
            request[PEER_KEY] = reg.authenticate_peer(peer_identity(ssl_object),
                                                    allow_decommissioned=request.path == decommission_path)
            response = await handler(request)
            return self._after_mutation(response) if request.method == "POST" else response

        app = web.Application(middlewares=[error_middleware, peer_middleware], client_max_size=MAX_BODY_BYTES)

        def peer(request: web.Request) -> Peer:
            return request[PEER_KEY]

        async def grants(request: web.Request) -> web.Response:
            return json_response(reg.nvr_sync(peer(request), self.config.lease_seconds))

        async def camera_states(request: web.Request) -> web.Response:
            return json_response(reg.camera_states(peer(request), await read_json(request)))

        async def event_applied(request: web.Request) -> web.Response:
            return json_response(reg.event_applied(peer(request), request.match_info["event_id"],
                                                   await read_json(request)))

        async def access_request(request: web.Request) -> web.Response:
            return json_response(reg.create_access_request(peer(request), await read_json(request)), 201)

        async def my_access(request: web.Request) -> web.Response:
            if peer(request).role != "manager":
                raise ApiError(403, "FORBIDDEN", "only Managers have access requests")
            return json_response(reg.my_access(peer(request)))

        async def principal_self(request: web.Request) -> web.Response:
            return json_response(reg.principal_self(peer(request)))

        async def decommission(request: web.Request) -> web.Response:
            body = await read_json(request)
            reason = body.get("reason")
            return json_response(reg.decommission(peer(request), reason if isinstance(reason, str) else None))

        async def decommission_status(request: web.Request) -> web.Response:
            return json_response(reg.decommission_status(peer(request)))

        async def renew(request: web.Request) -> web.Response:
            return json_response(reg.renew(peer(request), await read_json(request)))

        async def renew_proof(request: web.Request) -> web.Response:
            return json_response(reg.complete_proof(request.match_info["request_id"], await read_json(request),
                                                    renewing=peer(request)))

        app.router.add_get("/v1/internal/grants", grants)
        app.router.add_post("/v1/internal/camera-states", camera_states)
        app.router.add_post("/v1/internal/grant-events/{event_id}/applied", event_applied)
        app.router.add_post("/v1/access-requests", access_request)
        app.router.add_get("/v1/access-requests/mine", my_access)
        app.router.add_get("/v1/principals/self", principal_self)
        app.router.add_post(decommission_path, decommission)
        app.router.add_get(decommission_path, decommission_status)
        app.router.add_post("/v1/certificates/renew", renew)
        app.router.add_post("/v1/certificates/renew/{request_id}/proof", renew_proof)
        return app

    # ------------------------------------------------------------------ dashboard API (Unix socket)
    def ui_app(self) -> web.Application:
        reg = self.registry

        @web.middleware
        async def kick_middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
            response = await handler(request)
            return self._after_mutation(response) if request.method == "POST" else response

        def actor(request: web.Request) -> str:
            return f"ui:{request[USER_KEY]}"

        app = web.Application(middlewares=[error_middleware, roles_middleware([APPROVER_ROLE]), kick_middleware],
                              client_max_size=MAX_BODY_BYTES)

        async def health(_request: web.Request) -> web.Response:
            return json_response({"status": "ok", "pid": os.getpid(), "serial": pki.serial_hex(self.cert)})

        async def overview(_request: web.Request) -> web.Response:
            return json_response(reg.overview())

        async def decide_registration(request: web.Request) -> web.Response:
            return json_response(reg.decide_enrollment(request.match_info["request_id"], await read_json(request),
                                                       actor(request)))

        async def assign(request: web.Request) -> web.Response:
            return json_response(reg.assign(await read_json(request), actor(request)))

        async def decide_access(request: web.Request) -> web.Response:
            return json_response(reg.decide_access(request.match_info["request_id"], await read_json(request),
                                                   actor(request)))

        async def revoke_grant(request: web.Request) -> web.Response:
            return json_response(reg.revoke_grant(request.match_info["grant_id"], await read_json(request),
                                                  actor(request)), 202)

        async def get_grant(request: web.Request) -> web.Response:
            return json_response(reg.grant(request.match_info["grant_id"]))

        async def revoke_certificate(request: web.Request) -> web.Response:
            body = await read_json(request)
            reason = body.get("reason")
            if reason is not None and (not isinstance(reason, str) or len(reason) > 300):
                raise ApiError(422, "INVALID_INPUT", "reason must be a short text")
            return json_response(reg.revoke_certificate(request.match_info["serial"], reason, actor(request)))

        async def renew_certificate(request: web.Request) -> web.Response:
            return json_response(reg.request_renewal(request.match_info["serial"], actor(request)))

        async def audit(request: web.Request) -> web.Response:
            try:
                limit = int(request.query.get("limit", "100"))
            except ValueError as exc:
                raise ApiError(422, "INVALID_INPUT", "limit must be an integer") from exc
            return json_response(reg.audit_entries(request.query.get("q"), request.query.get("action"), limit))

        app.router.add_get("/health", health)
        app.router.add_get("/v1/security/overview", overview)
        app.router.add_post("/v1/security/registrations/{request_id}/decision", decide_registration)
        app.router.add_post("/v1/security/assignments", assign)
        app.router.add_post("/v1/access-requests/{request_id}/decision", decide_access)
        app.router.add_post("/v1/grants/{grant_id}/revoke", revoke_grant)
        app.router.add_get("/v1/grants/{grant_id}", get_grant)
        app.router.add_post("/v1/security/certificates/{serial}/revoke", revoke_certificate)
        app.router.add_post("/v1/security/certificates/{serial}/renew", renew_certificate)
        app.router.add_get("/v1/security/audit", audit)
        return app


def socket_path(paths: Paths) -> Path:
    return paths.socket(UI_SOCKET)
