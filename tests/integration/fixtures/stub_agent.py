"""Minimal agent process for process-lifecycle tests (no crypto; never used by the real system).

Serves /health, /status and /decommission on the agent's Unix socket and keeps a
grandchild `sleep` running so tests can check that whole process groups are stopped.
"""

import asyncio
import os
import subprocess

from aiohttp import web

from nvrproto.config import Paths, camera_socket_name, manager_socket_name
from nvrproto.lifecycle import apply_home, base_parser, install_stop_signals, watch_parent


async def main() -> None:
    parser = base_parser("stub agent")
    parser.add_argument("--id", required=True)
    parser.add_argument("--kind", default="camera")
    args = parser.parse_args()
    apply_home(args.home)
    paths = Paths.default()
    name = camera_socket_name(args.id) if args.kind == "camera" else manager_socket_name(args.id)
    socket_path = paths.socket(name)
    grandchild = subprocess.Popen(["sleep", "600"])
    decommissioned = {"value": False}

    async def health(_):
        return web.json_response({"ok": True, "pid": os.getpid(), "grandchild": grandchild.pid})

    async def status(_):
        return web.json_response({"sendState": "IDLE", "decommissioned": decommissioned["value"]})

    async def decommission(_):
        decommissioned["value"] = True
        return web.json_response({"status": "DECOMMISSIONED"})

    app = web.Application()
    app.add_routes([web.get("/health", health), web.get("/status", status), web.post("/decommission", decommission)])
    runner = web.AppRunner(app)
    await runner.setup()
    socket_path.unlink(missing_ok=True)
    old_umask = os.umask(0o177)
    try:
        await web.UnixSite(runner, str(socket_path)).start()
    finally:
        os.umask(old_umask)
    stop = asyncio.Event()
    install_stop_signals(stop)
    watcher = asyncio.create_task(watch_parent(stop, 0.2))
    await stop.wait()
    watcher.cancel()
    grandchild.terminate()
    await runner.cleanup()
    socket_path.unlink(missing_ok=True)


if __name__ == "__main__":
    asyncio.run(main())
