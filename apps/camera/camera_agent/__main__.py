"""Entry point: python -m camera_agent --securenvr-home <root> --id <camera uuid>."""

from __future__ import annotations

import asyncio
import tempfile

from nvrproto.config import Paths, SystemConfig
from nvrproto.keystore import default_keystore
from nvrproto.lifecycle import apply_home, base_parser, install_stop_signals, watch_parent
from nvrproto.logs import setup_logging

from .agent import CameraAgent


async def serve(paths: Paths, camera_id: str) -> None:
    config = SystemConfig.load(paths)
    agent = CameraAgent(paths, config, default_keystore(paths, config), camera_id)
    stop = asyncio.Event()
    install_stop_signals(stop)
    watcher = asyncio.create_task(watch_parent(stop))
    await agent.start()
    try:
        await stop.wait()
    finally:
        watcher.cancel()
        await agent.stop()


def main() -> None:
    parser = base_parser("Secure NVR Camera Agent")
    parser.add_argument("--id", dest="camera_id", required=True)
    args = parser.parse_args()
    apply_home(args.home)
    paths = Paths.default()
    paths.ensure()
    setup_logging(f"camera-{args.camera_id[:8]}", paths.log_dir)
    tempfile.tempdir = str(paths.tmp_dir)
    asyncio.run(serve(paths, args.camera_id))


if __name__ == "__main__":
    main()
