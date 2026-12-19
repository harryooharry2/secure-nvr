"""Shared helpers for the v1.1 E2E and performance tests.

Everything goes through the running system: the NVR dashboard API (signed in as the local demo
account nvr_admin on its own port), the Supervisor's launcher Chrome for windows, and Playwright
Chrome pages opened with real single-use login tickets. TLS is verified against the local CA.
Demo passwords are read from var/secrets/demo-credentials.json and never printed.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from conftest import ROOT, System, wait_for

RESULTS = ROOT / "test-results" / "e2e-v11"
NVRCTL = [sys.executable, str(ROOT / "scripts" / "nvrctl.py")]
DEMO_TIMEOUT_S = 900.0
JOB_TIMEOUT_S = 300.0
PAGE_TIMEOUT_MS = 45_000


def load_settings():
    from supervisor.settings import Settings

    return Settings.load()


def demo_password(system: System, username: str) -> str:
    values = json.loads((system.paths.secrets_dir / "demo-credentials.json").read_text())
    return values[username]


def port_listening(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def save(name: str, data: dict) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.json"
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False, default=str))
    return path


class DashboardApi:
    """One dashboard origin with its own cookie jar (like one browser tab on that port)."""

    def __init__(self, system: System, port: int, slot: str, username: str, password: str | None = None) -> None:
        self.system = system
        self.slot = slot
        self.username = username
        self._password = password
        self.origin = f"https://localhost:{port}"
        self.client = httpx.Client(base_url=self.origin, verify=system.tls, timeout=60,
                                   headers={"Origin": self.origin})
        self.csrf = ""
        self.login()

    def login(self) -> dict:
        password = self._password if self._password is not None else demo_password(self.system, self.username)
        response = self.client.post("/v1/auth/login", json={"slot": self.slot, "username": self.username,
                                                            "password": password})
        response.raise_for_status()
        self.csrf = response.json()["csrfToken"]
        return response.json()

    def get(self, path: str):
        response = self.client.get(path)
        if response.status_code == 401:
            self.login()
            response = self.client.get(path)
        response.raise_for_status()
        return response.json()

    def send(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        def once():
            return self.client.request(method, path, json=body if body is not None else {},
                                       headers={"X-CSRF-Token": self.csrf, "Idempotency-Key": str(uuid.uuid4())})
        response = once()
        if response.status_code == 401:
            self.login()
            response = once()
        return response

    def close(self) -> None:
        self.client.close()


class Control(DashboardApi):
    """NVR dashboard control center API."""

    def __init__(self, system: System) -> None:
        self.settings = load_settings()
        super().__init__(system, self.settings.nvr_port, "nvr", "nvr_admin")

    # ------------------------------------------------------------------ state
    def overview(self) -> dict:
        return self.get("/v1/system/overview")

    def monitor(self) -> dict:
        return self.overview()["monitor"]

    def camera(self, index: int) -> dict:
        return next(c for c in self.monitor()["cameras"] if c["index"] == index)

    def manager(self, index: int) -> dict:
        return next(m for m in self.monitor()["managers"] if m["index"] == index)

    def nvr_channel(self, camera_id: str) -> dict | None:
        status = self.get("/v1/nvr/status")
        return next((c for c in status["channels"] if c["cameraId"] == camera_id), None)

    def nvr_status(self) -> dict:
        return self.get("/v1/nvr/status")

    def windows(self) -> list[dict]:
        return self.get("/v1/system/windows")["windows"]

    def window_keys(self) -> list[str]:
        return sorted(w["key"] for w in self.windows())

    def events(self, kind: str | None = None) -> list[dict]:
        entries = self.overview()["events"]
        return [e for e in entries if kind is None or e["type"] == kind]

    # ------------------------------------------------------------------ actions
    def _demo(self, operation: str, body: dict | None = None, timeout_s: float = DEMO_TIMEOUT_S) -> dict:
        response = self.send("POST", f"/v1/system/demo/{operation}", body or {})
        assert response.status_code == 202, response.text
        run_id = response.json()["runId"]

        def finished():
            run = self.get("/v1/system/demo")["run"]
            return run if run and run["runId"] == run_id and run["status"] != "RUNNING" else None
        return wait_for(finished, timeout_s, 1.0, f"demo {operation}")

    def start_demo(self, cameras: int, managers: int) -> tuple[dict, float]:
        started = time.monotonic()
        run = self._demo("start", {"cameraCount": cameras, "managerCount": managers, "openWindows": True})
        return run, time.monotonic() - started

    def stop_demo(self) -> dict:
        return self._demo("stop")

    def reset_demo(self) -> dict:
        return self._demo("reset")

    def apply(self, cameras: int, managers: int) -> dict:
        response = self.send("PUT", "/v1/system/config", {"cameraCount": cameras, "managerCount": managers})
        assert response.status_code in (200, 202), response.text

        def settled():
            topology = self.overview()["topology"]
            return topology if (topology["activeJobId"] is None and topology["cameraCount"] == cameras
                                and topology["managerCount"] == managers and topology["removing"] == 0) else None
        return wait_for(settled, JOB_TIMEOUT_S, 1.0, f"configuration {cameras}/{managers}")

    def launch(self, keys: list[str] | None = None) -> dict[str, dict]:
        response = self.send("POST", "/v1/system/launch", {"dashboards": keys} if keys else {})
        assert response.status_code == 200, response.text
        return response.json()["windows"]

    def close_window(self, key: str) -> bool:
        response = self.send("POST", f"/v1/system/windows/{key}/close")
        assert response.status_code == 200, response.text
        return response.json()["closed"]

    def tickets(self, keys: list[str]) -> dict[str, str]:
        response = self.send("POST", "/v1/system/tickets", {"dashboards": keys})
        assert response.status_code == 200, response.text
        return {key: entry["url"] for key, entry in response.json()["windows"].items()}

    def camera_action(self, camera_id: str, action: str) -> httpx.Response:
        return self.send("POST", f"/v1/system/cameras/{camera_id}/{action}")


def expected_keys(cameras: int, managers: int) -> list[str]:
    return sorted(["security", "nvr"] + [f"camera-{i:02d}" for i in range(1, cameras + 1)]
                  + [f"manager-{i:02d}" for i in range(1, managers + 1)])


def all_verified(control: Control, cameras: int, managers: int, timeout_s: float = 90.0) -> dict:
    """Every Manager shows every camera as TESLA- and AES-GCM-verified and fresh."""
    def ready():
        monitor = control.monitor()
        rows = monitor["managers"]
        ok = len(rows) == managers and all(m["activeStreams"] == cameras and m["tesla"] == "OK"
                                           and m["decryption"] == "OK" for m in rows)
        return monitor if ok else None
    return wait_for(ready, timeout_s, 1.0, f"{managers} Manager(s) verifying {cameras} stream(s)")


# ---------------------------------------------------------------------- pages

def open_dashboard(browser, control: Control, key: str, context=None):
    """A Playwright page on the dashboard's own port, signed in by a real single-use ticket."""
    url = control.tickets([key])[key]
    context = context or browser.new_context(viewport={"width": 1500, "height": 1000})
    page = context.new_page()
    page.goto(url)
    page.locator(".session-bar").wait_for(timeout=PAGE_TIMEOUT_MS)
    return context, page


STATE_LOG_SCRIPT = """() => {
  window.__stateLog = [];
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      const el = m.target;
      window.__stateLog.push({camera: el.dataset.camera || null, state: el.dataset.streamState, at: Date.now()});
    }
  });
  observer.observe(document.body, {subtree: true, attributes: true, attributeFilter: ['data-stream-state']});
}"""

LATENCY_SCRIPT = """(cameraId) => {
  window.__latency = [];
  const tile = document.querySelector(`.tile[data-camera="${cameraId}"]`);
  tile.querySelector('video').addEventListener('framelatency', (e) => window.__latency.push({at: Date.now(), ms: e.detail}));
}"""


def state_change_at(page, camera_id: str, state: str, since_ms: int, timeout_ms: int = 10_000) -> int:
    """Wall-clock ms at which the page showed `state` for the camera (recorded by STATE_LOG_SCRIPT)."""
    page.wait_for_function("""([c, s, t]) => (window.__stateLog || []).some(e => e.camera === c && e.state === s && e.at >= t)""",
                           arg=[camera_id, state, since_ms], timeout=timeout_ms)
    return page.evaluate("""([c, s, t]) => window.__stateLog.find(e => e.camera === c && e.state === s && e.at >= t).at""",
                         [camera_id, state, since_ms])


# ---------------------------------------------------------------------- SSE

class StreamEvents:
    """Collects pushed CAMERA_* events from the NVR dashboard's SSE stream (receive time in wall ms)."""

    def __init__(self, system: System) -> None:
        self.api = Control(system)
        self.events: list[dict] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self) -> "StreamEvents":
        self._thread.start()
        time.sleep(1.0)
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(5)
        self.api.close()

    def _run(self) -> None:
        try:
            with self.api.client.stream("GET", "/v1/ui/events?dashboard=nvr", timeout=None) as response:
                event = None
                for line in response.iter_lines():
                    if self._stop.is_set():
                        return
                    if line.startswith("event: "):
                        event = line[7:]
                    elif line.startswith("data: ") and event == "stream":
                        data = json.loads(line[6:])
                        data["receivedAtMs"] = int(time.time() * 1000)
                        self.events.append(data)
        except (httpx.HTTPError, ValueError):
            return

    def wait(self, camera_id: str, kind: str, since_ms: int, timeout_s: float = 10.0) -> dict:
        def found():
            return next((e for e in self.events if e["cameraId"] == camera_id and e["type"] == kind
                         and e["receivedAtMs"] >= since_ms), None)
        return wait_for(found, timeout_s, 0.02, f"{kind} for {camera_id[:8]}")


# ---------------------------------------------------------------------- restarts

def nvrctl(*args: str, env: dict[str, str] | None = None, timeout_s: float = 300.0) -> str:
    result = subprocess.run([*NVRCTL, *args], cwd=ROOT, env={**os.environ, **(env or {})}, text=True,
                            capture_output=True, timeout=timeout_s)
    assert result.returncode == 0, f"nvrctl {' '.join(args)} failed:\n{result.stdout}\n{result.stderr}"
    return result.stdout


@contextmanager
def production_mode(headless: bool):
    """Restarts the system with DEMO_MODE=false; afterwards restores demo mode (same launcher mode)."""
    nvrctl("down")
    nvrctl("up", env={"DEMO_MODE": "false"})
    try:
        yield
    finally:
        nvrctl("down")
        nvrctl("demo", env={"DEMO_MODE": "true", "DEMO_BROWSER_HEADLESS": "true" if headless else "false"})


def require_demo(system: System) -> Control:
    settings = load_settings()
    try:
        identity = httpx.get(f"https://localhost:{settings.nvr_port}/v1/instance", verify=system.tls, timeout=5).json()
    except (httpx.HTTPError, ssl.SSLError, ValueError):
        pytest.skip("NVR dashboard port is not answering: run `make demo`")
    if not identity.get("demo", {}).get("mode"):
        pytest.skip("system is not in demo mode: run `make demo`")
    return Control(system)
