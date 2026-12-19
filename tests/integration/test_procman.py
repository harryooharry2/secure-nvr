"""Process lifecycle with real child processes: group stop, restart, parent death, leftovers, topology."""

import asyncio
import os
import signal
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path

import psutil
import pytest

from nvrproto.config import Paths
from supervisor.backends import Backends
from supervisor.procman import ChildSpec, ProcessManager, find_leftovers, python_path, terminate_leftovers
from supervisor.runtime import SYSTEM_IDENTITY, AgentRuntime, wait_ready
from supervisor_env import build_env

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).parent / "fixtures"
STUB_MODULES = {"camera": "stub_agent", "manager": "stub_manager"}


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path.resolve())
    p.ensure()
    yield p
    terminate_leftovers(p.root, timeout_s=3)
    for leftover in p.socket_dir.glob("*"):
        leftover.unlink()
    p.socket_dir.rmdir()


def gone(pid: int) -> bool:
    try:
        return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True


async def wait_until(predicate, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.05)
    return predicate()


async def start_stub(manager: ProcessManager, backends: Backends, restart: bool = True):
    camera_id = str(uuid.uuid4())
    child = await manager.start(ChildSpec(f"camera:{camera_id}", "stub_agent", ["--id", camera_id], restart))
    backend = backends.camera(camera_id)
    await wait_ready(backend, 10)
    _, health = await backend.call("GET", "/health", SYSTEM_IDENTITY)
    return camera_id, child, health


async def test_stop_terminates_the_whole_process_group(paths):
    manager, backends = ProcessManager(paths, (FIXTURES,)), Backends(paths)
    camera_id, child, health = await start_stub(manager, backends)
    assert health["pid"] == child.pid and not gone(health["grandchild"])
    await manager.stop(f"camera:{camera_id}")
    assert await wait_until(lambda: gone(health["pid"]) and gone(health["grandchild"]))
    await backends.close()


async def test_crashed_child_is_restarted(paths):
    manager, backends = ProcessManager(paths, (FIXTURES,)), Backends(paths)
    camera_id, child, health = await start_stub(manager, backends)
    os.killpg(health["pid"], signal.SIGKILL)
    assert await wait_until(lambda: child.restarts == 1 and child.pid not in (None, health["pid"]), 6)
    await wait_ready(backends.camera(camera_id), 10)
    await manager.stop_all()
    await backends.close()


async def test_children_exit_when_the_supervisor_dies(paths):
    script = textwrap.dedent(f"""
        import asyncio, sys, uuid
        from pathlib import Path
        from nvrproto.config import Paths
        from supervisor.procman import ChildSpec, ProcessManager
        async def main():
            manager = ProcessManager(Paths(Path({str(paths.root)!r})), (Path({str(FIXTURES)!r}),))
            child = await manager.start(ChildSpec("camera:x", "stub_agent", ["--id", str(uuid.uuid4())]))
            print(child.pid, flush=True)
            await asyncio.sleep(600)
        asyncio.run(main())
    """)
    env = dict(os.environ, PYTHONPATH=python_path())
    parent = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, env=env, text=True)
    child_pid = int(parent.stdout.readline())
    assert not gone(child_pid)
    parent.kill()
    parent.wait()
    assert await wait_until(lambda: gone(child_pid), 5), "child outlived its Supervisor"


async def test_leftovers_are_found_by_marker_and_terminated(paths):
    manager, backends = ProcessManager(paths, (FIXTURES,)), Backends(paths)
    _, child, health = await start_stub(manager, backends, restart=False)
    assert [p.pid for p in find_leftovers(paths.root)] == [child.pid]
    assert terminate_leftovers(paths.root, timeout_s=3) == 1
    assert await wait_until(lambda: gone(health["pid"]) and gone(health["grandchild"]))
    assert find_leftovers(paths.root) == []
    await manager.stop_all()
    await backends.close()


async def test_topology_changes_leave_no_orphan_processes(tmp_path):
    env = build_env(tmp_path.resolve(), control=None)
    procman = ProcessManager(env.paths, (FIXTURES,))
    runtime = AgentRuntime(procman, env.gateway.backends, env.gateway.sources, STUB_MODULES)
    topology = env.gateway.topology
    topology.control = runtime
    try:
        topology.start_job(topology.ensure_initialized())
        await topology.wait_idle()

        def running_ids():
            return {row["id"] for kind in ("camera", "manager") for row in topology.running(kind)}

        def process_ids():
            return {name.split(":", 1)[1] for name, c in procman.children.items() if c.pid is not None}

        def leftover_pids():
            return {p.pid for p in find_leftovers(env.paths.root)}

        assert process_ids() == running_ids() and len(running_ids()) == 5
        assert leftover_pids() == {c.pid for c in procman.children.values()}

        await topology.apply(5, 3, [], topology.revision(), actor="lab")
        await topology.wait_idle()
        assert process_ids() == running_ids() and len(running_ids()) == 8

        cameras = [row["id"] for row in topology.running("camera")]
        managers = [row["id"] for row in topology.running("manager")]
        doomed = cameras[3:] + managers[2:]
        doomed_pids = {procman.children[f"{kind}:{i}"].pid
                       for kind, ids in (("camera", cameras[3:]), ("manager", managers[2:])) for i in ids}
        await topology.apply(3, 2, doomed, topology.revision(), actor="lab")
        await topology.wait_idle()
        assert process_ids() == running_ids() and len(running_ids()) == 5
        assert not set(doomed) & running_ids()
        assert await wait_until(lambda: all(gone(pid) for pid in doomed_pids))
        assert leftover_pids() == {c.pid for c in procman.children.values()}
        assert set(cameras[:3]) <= running_ids()
    finally:
        await procman.stop_all()
        await env.gateway.backends.close()
        env.close()
