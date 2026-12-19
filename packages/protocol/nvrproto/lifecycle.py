"""Child-process conventions shared by every Secure NVR service.

The Supervisor starts each service with `--securenvr-home <root>` (a marker that also
lets `nvrctl down` find leftovers) and `SECURENVR_PARENT_PID`. Children exit when
that parent disappears, so a crashed Supervisor leaves no orphans behind.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import signal
from pathlib import Path

HOME_FLAG = "--securenvr-home"
PARENT_ENV = "SECURENVR_PARENT_PID"


def base_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(HOME_FLAG, dest="home", type=Path, default=None)
    return parser


def apply_home(home: Path | None) -> None:
    if home is not None:
        os.environ["SECURENVR_HOME"] = str(home.resolve())


async def watch_parent(stop: asyncio.Event, interval_s: float = 1.0) -> None:
    expected = os.environ.get(PARENT_ENV)
    if not expected:
        return
    parent = int(expected)
    while not stop.is_set():
        if os.getppid() != parent:
            stop.set()
            return
        try:
            await asyncio.wait_for(stop.wait(), interval_s)
        except asyncio.TimeoutError:
            pass


def install_stop_signals(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
