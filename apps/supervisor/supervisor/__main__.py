"""Supervisor process: starts Security and NVR, restores the topology, serves the dashboards.

The combined console listens on 127.0.0.1:8443; v1.1 dashboards get their own loopback
origins (Security :3000, NVR :3100, Camera N :3200+N, Manager N :3300+N by default).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import logging
import os
import tempfile

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nvrproto.config import Paths, SystemConfig
from nvrproto.db import Database
from nvrproto.keystore import default_keystore
from nvrproto.lifecycle import apply_home, base_parser, install_stop_signals
from nvrproto.logs import setup_logging
from nvrproto.tlsctx import server_context
from security_server.bootstrap import load_ui_identity

from .auth import AccountStore, SessionStore
from .backends import Backends
from .gateway import Gateway, create_app
from .idempotency import IdempotencyStore
from .instances import DashboardListeners, bind_tcp, server_config
from .migrations import MIGRATIONS
from .procman import ChildSpec, ProcessManager, terminate_leftovers
from .runtime import AgentRuntime, wait_ready
from .settings import Settings, SettingsError
from .sources import CaptureSessions, SourceService
from .topology import KINDS, TopologyService

log = logging.getLogger("supervisor")

SERVICE_READY_TIMEOUT_S = 45.0


def spki_pin(cert_pem: bytes) -> str:
    """base64(SHA-256(SubjectPublicKeyInfo)) of the UI certificate, for the launcher's pinned TLS check."""
    certificate = x509.load_pem_x509_certificate(cert_pem)
    spki = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


async def run(paths: Paths) -> None:
    config = SystemConfig.load(paths)
    paths.ensure()
    setup_logging("supervisor", paths.log_dir)
    try:
        settings = Settings.load()
        settings.check_ports({config.ui_port, config.enroll_port, config.security_mtls_port, config.nvr_mtls_port})
    except SettingsError as exc:
        log.error("invalid configuration (.env / environment): %s", exc)
        raise SystemExit(2) from exc
    if settings.demo_mode:
        log.warning("DEMO_MODE is on (local development only): demo accounts, auto login and the window "
                    "launcher are enabled")
    tempfile.tempdir = str(paths.tmp_dir)
    stale = terminate_leftovers(paths.root)
    if stale:
        log.warning("stopped %d leftover service process(es) from a previous run", stale)
    pid_file = paths.run_dir / "supervisor.pid"
    pid_file.write_text(str(os.getpid()))

    stop = asyncio.Event()
    install_stop_signals(stop)

    db = Database(paths.db_dir / "supervisor.db", MIGRATIONS)
    accounts = AccountStore(db)
    created = accounts.ensure_initial(paths.secrets_dir / "credentials.txt")
    if created:
        log.info("created initial accounts %s (passwords in var/secrets/credentials.txt)",
                 ", ".join(name for name, _ in created))
    keystore = default_keystore(paths, config)
    ui_cert_pem, ui_key = load_ui_identity(paths, keystore)
    ui_context = server_context(ui_cert_pem, ui_key, None, require_client_cert=False, tmp_dir=paths.tmp_dir)
    del ui_key

    sessions = SessionStore()
    backends = Backends(paths)
    sources = SourceService(db, paths.assets_dir, paths.tmp_dir)
    procman = ProcessManager(paths)
    runtime = AgentRuntime(procman, backends, sources)
    topology = TopologyService(db, accounts, sessions, runtime, config.namespace,
                               paths.secrets_dir / "credentials.txt",
                               limits={kind: settings.limits(kind) for kind in KINDS},
                               defaults={kind: settings.default_count(kind) for kind in KINDS})
    gateway = Gateway(config, paths, accounts, sessions, IdempotencyStore(db), topology, sources,
                      CaptureSessions(), backends, settings=settings, processes=procman,
                      spki_pin=spki_pin(ui_cert_pem))
    app = create_app(gateway)
    gateway.listeners = DashboardListeners(app, ui_context, config.host, gateway.dashboards)
    topology.observers.append(gateway.after_topology_change)

    listener = bind_tcp(config.host, config.ui_port)
    server = uvicorn.Server(server_config(app, lambda _config, _default: ui_context, 3))
    server.capture_signals = contextlib.nullcontext  # the Supervisor owns SIGTERM/SIGINT and the shutdown order
    serve_task = asyncio.create_task(server.serve(sockets=[listener]), name="gateway")

    try:
        await procman.start(ChildSpec("security", "security_server"))
        await wait_ready(backends.security, SERVICE_READY_TIMEOUT_S)
        await procman.start(ChildSpec("nvr", "nvr_server"))
        await wait_ready(backends.nvr, SERVICE_READY_TIMEOUT_S)
        await topology.restore()
        job = topology.ensure_initialized()
        if job:
            topology.start_job(job)
        await gateway.start_background()
        log.info("Secure NVR is up: console https://%s:%d", config.host, config.ui_port)
        for dashboard in gateway.dashboards.current():
            log.info("  %-16s %s", dashboard.name, dashboard.url(settings.dashboard_host))
        await stop.wait()
    finally:
        log.info("shutting down")
        server.should_exit = True
        await gateway.close_background()
        agents = tuple(name for name in procman.children if name.startswith(("camera:", "manager:")))
        await procman.stop_all(first=agents + ("nvr",))
        await asyncio.gather(serve_task, return_exceptions=True)
        await backends.close()
        db.close()
        pid_file.unlink(missing_ok=True)


def main() -> None:
    args = base_parser("Secure NVR Supervisor").parse_args()
    apply_home(args.home)
    asyncio.run(run(Paths.default()))


if __name__ == "__main__":
    main()
