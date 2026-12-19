"""Entry point: python -m security_server --securenvr-home <root>."""

from __future__ import annotations

import asyncio
import tempfile

from nvrproto.config import Paths, SystemConfig
from nvrproto.keystore import default_keystore
from nvrproto.lifecycle import apply_home, base_parser, install_stop_signals, watch_parent
from nvrproto.logs import setup_logging

from .server import SecurityServer


async def serve(paths: Paths) -> None:
    config = SystemConfig.load(paths)
    server = SecurityServer(paths, config, default_keystore(paths, config))
    stop = asyncio.Event()
    install_stop_signals(stop)
    watcher = asyncio.create_task(watch_parent(stop))
    await server.start()
    try:
        await stop.wait()
    finally:
        watcher.cancel()
        await server.stop()
        server.db.close()


def main() -> None:
    args = base_parser("Secure NVR Security Server").parse_args()
    apply_home(args.home)
    paths = Paths.default()
    paths.ensure()
    setup_logging("security", paths.log_dir)
    tempfile.tempdir = str(paths.tmp_dir)
    asyncio.run(serve(paths))


if __name__ == "__main__":
    main()
