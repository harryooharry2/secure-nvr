"""The real `python -m security_server` process with keys in the macOS Keychain (test service name)."""

import asyncio
import dataclasses
import os
import signal
import subprocess
import sys
import uuid

import pytest

from nvrproto.config import Paths
from nvrproto.enrollment import EnrollmentClient
from nvrproto.keystore import KeychainKeyStore
from nvrproto.lifecycle import HOME_FLAG
from security_env import APPROVER, free_port
from security_server import bootstrap
from supervisor.backends import UnixBackend
from supervisor.procman import python_path
from supervisor.runtime import wait_ready

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(sys.platform != "darwin", reason="macOS Keychain only")]


@pytest.fixture
def system(tmp_path):
    paths = Paths(tmp_path.resolve())
    paths.ensure()
    service = f"com.securenvr.test.{os.getpid()}.{uuid.uuid4().hex[:6]}"
    keystore = KeychainKeyStore(service, paths.keychain_index)
    config = bootstrap.initialize(paths, keystore).config
    config = dataclasses.replace(config, keychain_service=service, enroll_port=free_port(),
                                 security_mtls_port=free_port(), nvr_mtls_port=free_port())
    config.save(paths)
    yield paths, config, keystore
    for name in keystore.names():
        keystore.delete(name)
    for leftover in paths.socket_dir.glob("*"):
        leftover.unlink()
    paths.socket_dir.rmdir()


async def test_security_process_serves_enrollment_and_stops_cleanly(system):
    paths, config, keystore = system
    env = {**os.environ, "PYTHONPATH": python_path()}
    proc = subprocess.Popen([sys.executable, "-m", "security_server", HOME_FLAG, str(paths.root)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    ui = UnixBackend("security", paths.socket("security-ui"))
    client = EnrollmentClient(paths, config, keystore, "camera", str(uuid.uuid4()))
    try:
        await wait_ready(ui, 20.0, alive=lambda: proc.poll() is None)
        status, health = await ui.call("GET", "/health")
        assert status == 200 and health["pid"] == proc.pid
        assert oct(paths.socket("security-ui").stat().st_mode & 0o777) == "0o600"

        state = await client.request()
        status, _ = await ui.call("POST", f"/v1/security/registrations/{state['requestId']}/decision", APPROVER,
                                  {"decision": "APPROVE", "nvrId": config.nvr_id})
        assert status == 200
        assert (await client.poll())["status"] == "ACTIVE"
        assert client.identity() is not None
        assert keystore.get(client.key_name) is not None
    finally:
        await client.close()
        await ui.close()
        proc.send_signal(signal.SIGTERM)
        _, stderr = proc.communicate(timeout=10)
    assert proc.returncode == 0, stderr.decode()[-2000:]
    assert not paths.socket("security-ui").exists()
    log_text = (paths.log_dir / "security.log").read_text()
    assert "Security listening" in log_text and "Traceback" not in log_text
