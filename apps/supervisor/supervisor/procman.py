"""Child process lifecycle: spawn, restart with backoff, stop the whole process group.

Each child runs in its own session/process group so stopping it also stops helpers it
started (FFmpeg). A pid registry under var/run lets a fresh Supervisor or `nvrctl down`
clean up after a crash.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from nvrproto.config import Paths
from nvrproto.lifecycle import HOME_FLAG, PARENT_ENV

log = logging.getLogger("supervisor.procman")

STOP_TIMEOUT_S = 8.0
MAX_BACKOFF_S = 30.0


@dataclass
class ChildSpec:
    name: str
    module: str
    args: list[str] = field(default_factory=list)
    restart: bool = True


@dataclass
class Child:
    spec: ChildSpec
    process: asyncio.subprocess.Process | None = None
    state: str = "STARTING"
    restarts: int = 0
    started_at: float = 0.0
    last_exit: int | None = None
    monitor: asyncio.Task | None = None

    @property
    def pid(self) -> int | None:
        return self.process.pid if self.process is not None and self.process.returncode is None else None


SOURCE_ROOT = Path(__file__).resolve().parents[3]


def python_path(source_root: Path = SOURCE_ROOT) -> str:
    """Import path for service modules; the data root (SECURENVR_HOME) may live elsewhere."""
    parts = [source_root / "packages" / "protocol"] + [source_root / "apps" / name for name in
                                                       ("security", "nvr", "camera", "manager", "supervisor")]
    return os.pathsep.join(str(part) for part in parts)


def is_our_process(proc: psutil.Process, root: Path) -> bool:
    try:
        cmdline = proc.cmdline()
    except (psutil.Error, OSError):
        return False
    for index, arg in enumerate(cmdline[:-1]):
        if arg == HOME_FLAG and Path(cmdline[index + 1]) == root:
            return True
    return False


def kill_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        log.warning("not allowed to signal process group %d", pid)


def find_leftovers(root: Path) -> list[psutil.Process]:
    me = os.getpid()
    return [proc for proc in psutil.process_iter() if proc.pid != me and is_our_process(proc, root)]


def terminate_leftovers(root: Path, timeout_s: float = STOP_TIMEOUT_S) -> int:
    """Stops service processes of this installation that no live Supervisor owns."""
    leftovers = find_leftovers(root)
    for proc in leftovers:
        kill_group(proc.pid, signal.SIGTERM)
    _, alive = psutil.wait_procs(leftovers, timeout=timeout_s)
    for proc in alive:
        kill_group(proc.pid, signal.SIGKILL)
    return len(leftovers)


class ProcessManager:
    def __init__(self, paths: Paths, extra_pythonpath: tuple[Path, ...] = ()) -> None:
        self.paths = paths
        self.extra_pythonpath = extra_pythonpath
        self.children: dict[str, Child] = {}
        self._closing = False

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([python_path(), *map(str, self.extra_pythonpath)])
        env["SECURENVR_HOME"] = str(self.paths.root)
        env[PARENT_ENV] = str(os.getpid())
        env["PYTHONUNBUFFERED"] = "1"
        return env

    def _log_path(self, name: str) -> Path:
        return self.paths.log_dir / f"{name.replace(':', '-')}.console.log"

    async def _spawn(self, child: Child) -> None:
        spec = child.spec
        argv = [sys.executable, "-m", spec.module, HOME_FLAG, str(self.paths.root), *spec.args]
        log_file = open(self._log_path(spec.name), "ab", buffering=0)
        try:
            child.process = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL, stdout=log_file, stderr=log_file, env=self._env(),
                cwd=str(self.paths.root), start_new_session=True)
        finally:
            log_file.close()
        child.state = "RUNNING"
        child.started_at = time.monotonic()
        self._write_registry()
        log.info("started %s pid=%d", spec.name, child.process.pid)

    async def start(self, spec: ChildSpec) -> Child:
        existing = self.children.get(spec.name)
        if existing is not None and existing.pid is not None:
            return existing
        child = Child(spec)
        self.children[spec.name] = child
        await self._spawn(child)
        child.monitor = asyncio.create_task(self._monitor(child), name=f"monitor-{spec.name}")
        return child

    async def _monitor(self, child: Child) -> None:
        backoff = 1.0
        while True:
            assert child.process is not None
            code = await child.process.wait()
            child.last_exit = code
            self._write_registry()
            if child.state == "STOPPING" or self._closing or not child.spec.restart:
                child.state = "EXITED"
                return
            uptime = time.monotonic() - child.started_at
            backoff = 1.0 if uptime > 60 else min(MAX_BACKOFF_S, backoff * 2)
            child.state = "RESTARTING"
            child.restarts += 1
            log.warning("%s exited with %s; restarting in %.0fs", child.spec.name, code, backoff)
            await asyncio.sleep(backoff)
            if child.state != "RESTARTING" or self._closing:
                child.state = "EXITED"
                return
            await self._spawn(child)

    async def stop(self, name: str, timeout_s: float = STOP_TIMEOUT_S) -> None:
        child = self.children.get(name)
        if child is None:
            return
        child.state = "STOPPING"
        process = child.process
        if process is not None and process.returncode is None:
            kill_group(process.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(process.wait(), timeout_s)
            except asyncio.TimeoutError:
                log.warning("%s did not stop in %.0fs; killing", name, timeout_s)
                kill_group(process.pid, signal.SIGKILL)
                await process.wait()
        if child.monitor is not None:
            await asyncio.gather(child.monitor, return_exceptions=True)
        self.children.pop(name, None)
        self._write_registry()

    async def stop_all(self, first: tuple[str, ...] = ()) -> None:
        """Stops the named children first (in order), then the rest concurrently."""
        self._closing = True
        for name in first:
            await self.stop(name)
        await asyncio.gather(*(self.stop(name) for name in list(self.children)))

    def status(self) -> dict[str, dict]:
        return {name: {"pid": child.pid, "state": child.state, "restarts": child.restarts,
                       "lastExit": child.last_exit} for name, child in self.children.items()}

    def _write_registry(self) -> None:
        registry = {name: child.pid for name, child in self.children.items() if child.pid is not None}
        path = self.paths.run_dir / "children.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"supervisor": os.getpid(), "children": registry}))
        os.chmod(tmp, 0o600)
        tmp.replace(path)
