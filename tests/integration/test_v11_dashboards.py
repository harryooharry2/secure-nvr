"""v1.1 per-instance dashboards in-process: identity per port, session isolation in one cookie jar,
login tickets, autofill, production mode, NVR-side configuration (real gateway, DB and scrypt)."""

import json
import uuid

import httpx
import pytest

from supervisor.settings import Settings
from supervisor_env import build_env

pytestmark = pytest.mark.integration

DEMO = Settings(demo_mode=True, demo_auto_login=True, demo_autofill=True, demo_auto_approve=True)


class Browser:
    """One cookie jar for every localhost port, like a real browser."""

    def __init__(self, app) -> None:
        self.app = app
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app))
        self.csrf: dict[tuple[int, str], str] = {}

    @staticmethod
    def origin(port: int) -> str:
        return f"https://localhost:{port}"

    async def get(self, port: int, path: str, **kwargs) -> httpx.Response:
        return await self.http.get(self.origin(port) + path, headers={"Origin": self.origin(port),
                                                                       **kwargs.pop("headers", {})}, **kwargs)

    async def post(self, port: int, path: str, body=None, slot: str | None = None, origin: str | None = None,
                   method: str = "POST") -> httpx.Response:
        headers = {"Origin": origin or self.origin(port), "Idempotency-Key": str(uuid.uuid4())}
        if slot and (port, slot) in self.csrf:
            headers["X-CSRF-Token"] = self.csrf[(port, slot)]
        return await self.http.request(method, self.origin(port) + path, json=body, headers=headers)

    async def login(self, port: int, slot: str, username: str, password: str, origin: str | None = None):
        response = await self.post(port, "/v1/auth/login", {"slot": slot, "username": username, "password": password},
                                   origin=origin)
        if response.status_code == 200:
            self.csrf[(port, slot)] = response.json()["csrfToken"]
        return response

    async def close(self) -> None:
        await self.http.aclose()


@pytest.fixture
async def demo_env(tmp_path):
    environment = build_env(tmp_path, settings=DEMO)
    environment.gateway.topology.start_job(environment.gateway.topology.ensure_initialized())
    await environment.gateway.topology.wait_idle()
    await environment.gateway.after_topology_change()
    yield environment
    await environment.gateway.topology.wait_idle()
    await environment.gateway.feeds.close()
    environment.close()


@pytest.fixture
async def browser(demo_env):
    from supervisor.gateway import create_app
    b = Browser(create_app(demo_env.gateway))
    yield b
    await b.close()


def demo_password(env, username: str) -> str:
    return json.loads((env.paths.secrets_dir / "demo-credentials.json").read_text())[username]


def ids(env, kind: str) -> list[str]:
    return [row["id"] for row in env.gateway.topology.running(kind)]


async def test_each_port_serves_one_identified_dashboard(demo_env, browser):
    cameras, managers = ids(demo_env, "camera"), ids(demo_env, "manager")
    expected = {3000: ("security", "Security Server", None), 3100: ("nvr", "NVR Server", None),
                3201: ("camera", "Camera 01", cameras[0]), 3203: ("camera", "Camera 03", cameras[2]),
                3302: ("manager", "NVR Manager 02", managers[1])}
    for port, (kind, name, instance_id) in expected.items():
        info = (await browser.get(port, "/v1/instance")).json()
        assert (info["kind"], info["name"], info["instanceId"]) == (kind, name, instance_id), port
        assert info["url"] == f"https://localhost:{port}/" and info["demo"]["autoLogin"] is True
    assert (await browser.get(3204, "/v1/instance")).status_code == 410  # no Camera 04 in this topology
    assert (await browser.get(3201, "/v1/ui/config")).json()["origins"] == [
        "https://127.0.0.1:3201", "https://localhost:3201"]


async def test_sessions_are_isolated_between_dashboards_in_one_browser(demo_env, browser):
    cameras = ids(demo_env, "camera")
    managers = ids(demo_env, "manager")
    assert (await browser.login(3201, "camera", "camera_01", demo_password(demo_env, "camera_01"))).status_code == 200
    assert (await browser.login(3202, "camera", "camop", "cam-pw")).status_code == 200
    names = {c.name for c in browser.http.cookies.jar}
    assert {"__Host-nvr-i-camera-01", "__Host-nvr-i-camera-02"} <= names  # both cookies sent to every port

    first = (await browser.get(3201, "/v1/auth/session", params={"slot": "camera"})).json()
    second = (await browser.get(3202, "/v1/auth/session", params={"slot": "camera"})).json()
    assert (first["username"], first["dashboard"]) == ("camera_01", "camera-01")
    assert (second["username"], second["dashboard"]) == ("camop", "camera-02")

    # A dashboard operates only its own camera, whatever the account could do elsewhere.
    listed = (await browser.get(3202, "/v1/cameras")).json()
    assert [c["id"] for c in listed] == [cameras[1]]
    assert (await browser.get(3202, f"/v1/cameras/{cameras[0]}")).status_code == 404
    assert (await browser.get(3201, f"/v1/cameras/{cameras[0]}")).status_code == 200

    # camera_01 is bound to Camera 01; a session token never works under another dashboard's cookie.
    other = await browser.login(3203, "camera", "camera_01", demo_password(demo_env, "camera_01"))
    assert other.status_code == 403
    token = browser.http.cookies.get("__Host-nvr-i-camera-01")
    stolen = httpx.AsyncClient(transport=httpx.ASGITransport(app=browser.app),
                               cookies={"__Host-nvr-i-camera-03": token})
    response = await stolen.get("https://localhost:3203/v1/auth/session", params={"slot": "camera"})
    assert response.json() == {"authenticated": False}
    await stolen.aclose()

    # Wrong origin, wrong slot, wrong Manager.
    assert (await browser.login(3201, "camera", "camop", "cam-pw", origin="https://localhost:3202")).status_code == 403
    assert (await browser.login(3201, "nvr", "nvrop", "nvr-pw")).status_code == 403
    assert (await browser.login(3302, "viewer", "manager_01", demo_password(demo_env, "manager_01"))).status_code \
        == 403
    assert (await browser.login(3301, "viewer", "manager_01", demo_password(demo_env, "manager_01"))).status_code \
        == 200
    status = await browser.get(3301, "/v1/viewer/status")
    assert status.status_code == 503 and status.json()["message"] == f"manager:{managers[0]} is not running"

    # Logging out of one dashboard leaves the others signed in.
    logout = await browser.post(3201, "/v1/auth/logout", {"slot": "camera"}, slot="camera")
    assert logout.status_code == 204
    assert (await browser.get(3201, "/v1/auth/session", params={"slot": "camera"})).json() == {"authenticated": False}
    assert (await browser.get(3202, "/v1/auth/session", params={"slot": "camera"})).json()["username"] == "camop"
    assert (await browser.get(3301, "/v1/auth/session", params={"slot": "viewer"})).json()["username"] == "manager_01"


async def test_login_tickets_are_bound_single_use_and_never_logged(demo_env, browser):
    gw = demo_env.gateway
    camera_one = gw.dashboards.by_key("camera-01")
    ticket = (await gw.issue_tickets([camera_one]))["camera-01"]
    wrong = await browser.post(3202, "/v1/auth/ticket", {"slot": "camera", "ticket": ticket})
    assert wrong.status_code == 401
    assert (await browser.post(3201, "/v1/auth/ticket", {"slot": "camera", "ticket": ticket})).status_code == 401
    ticket = (await gw.issue_tickets([camera_one]))["camera-01"]
    foreign = await browser.post(3201, "/v1/auth/ticket", {"slot": "camera", "ticket": ticket},
                                 origin="https://evil.example")
    assert foreign.status_code == 403
    ticket = (await gw.issue_tickets([camera_one]))["camera-01"]
    ok = await browser.post(3201, "/v1/auth/ticket", {"slot": "camera", "ticket": ticket})
    assert ok.status_code == 200 and ok.json()["username"] == "camera_01" and ok.json()["dashboard"] == "camera-01"
    assert (await browser.post(3201, "/v1/auth/ticket", {"slot": "camera", "ticket": ticket})).status_code == 401
    log_text = json.dumps(gw.hub.entries(500))
    assert ticket not in log_text and demo_password(demo_env, "camera_01") not in log_text
    assert "LOGIN" in log_text and "LOGIN_FAILED" in log_text


async def test_autofill_is_same_origin_only(demo_env, browser):
    headers = {"X-NVR-Autofill": "1"}
    assert (await browser.get(3201, "/v1/demo/autofill")).status_code == 403
    cross = await browser.get(3201, "/v1/demo/autofill", headers={**headers, "Sec-Fetch-Site": "same-site"})
    assert cross.status_code == 403
    filled = await browser.get(3201, "/v1/demo/autofill", headers=headers)
    assert filled.json() == {"username": "camera_01", "password": demo_password(demo_env, "camera_01")}
    assert filled.headers["cache-control"] == "no-store"
    console = await browser.http.get("https://127.0.0.1:8443/v1/demo/autofill",
                                     headers={**headers, "Origin": "https://127.0.0.1:8443"})
    assert console.status_code == 404


async def test_nvr_dashboard_changes_counts_and_retires_removed_dashboards(demo_env, browser):
    gw = demo_env.gateway
    before = ids(demo_env, "camera")
    assert (await browser.login(3100, "nvr", "nvr_admin", demo_password(demo_env, "nvr_admin"))).status_code == 200
    assert (await browser.login(3302, "viewer", "manager_02", demo_password(demo_env, "manager_02"))).status_code \
        == 200

    grow = await browser.post(3100, "/v1/system/config", {"cameraCount": 5, "managerCount": 1}, slot="nvr",
                              method="PUT")
    assert grow.status_code == 202, grow.text
    await gw.topology.wait_idle()
    await gw.after_topology_change()
    assert ids(demo_env, "camera")[:3] == before  # existing cameras are kept
    assert (await browser.get(3205, "/v1/instance")).json()["name"] == "Camera 05"
    assert (await browser.get(3302, "/v1/instance")).status_code == 410
    assert not any(s.dashboard == "manager-02" for s in gw.sessions.active())
    assert gw.accounts.get("manager_02").disabled and not gw.accounts.get("camera_05").disabled

    removed = set(ids(demo_env, "camera")[2:])
    shrink = await browser.post(3100, "/v1/system/config", {"cameraCount": 2, "managerCount": 1}, slot="nvr",
                                method="PUT")
    assert shrink.status_code == 202
    await gw.topology.wait_idle()
    assert ids(demo_env, "camera") == before[:2]  # the highest-numbered cameras went first
    assert {("camera", cid) for cid in removed} <= set(demo_env.control.decommissioned)

    too_many = await browser.post(3100, "/v1/system/config", {"cameraCount": 17, "managerCount": 1}, slot="nvr",
                                  method="PUT")
    assert too_many.status_code == 422 and too_many.json()["code"] == "OUT_OF_RANGE"
    layout = await browser.post(3100, "/v1/system/config", {"windowLayout": "3x2"}, slot="nvr", method="PUT")
    assert layout.status_code == 200 and gw.layout() == "3x2"
    overview = (await browser.get(3100, "/v1/system/overview")).json()
    assert overview["settings"]["windowLayout"] == "3x2" and overview["topology"]["cameraCount"] == 2
    assert [c["name"] for c in overview["monitor"]["cameras"]] == ["Camera 01", "Camera 02"]
    assert overview["monitor"]["cameras"][0]["agent"] == "DOWN"  # no agents in this test: reported, not invented


async def test_nvr_camera_actions_validate_before_touching_agents(demo_env, browser):
    camera = ids(demo_env, "camera")[0]
    await browser.login(3100, "nvr", "nvr_admin", demo_password(demo_env, "nvr_admin"))
    bogus = await browser.post(3100, f"/v1/system/cameras/{camera}/explode", {}, slot="nvr")
    assert bogus.status_code == 404
    unknown = await browser.post(3100, f"/v1/system/cameras/{uuid.uuid4()}/stop", {}, slot="nvr")
    assert unknown.status_code == 404
    no_source = await browser.post(3100, f"/v1/system/cameras/{camera}/start", {}, slot="nvr")
    assert no_source.status_code == 503  # the agent is not running in this test
    assert (await browser.post(3201, f"/v1/system/cameras/{camera}/stop", {}, slot="camera")).status_code == 403


async def test_production_mode_disables_every_demo_path(tmp_path):
    from supervisor.gateway import create_app
    env = build_env(tmp_path)  # Settings(): DEMO_MODE off
    env.gateway.topology.start_job(env.gateway.topology.ensure_initialized())
    await env.gateway.topology.wait_idle()
    await env.gateway.after_topology_change()
    browser = Browser(create_app(env.gateway))
    try:
        assert env.gateway.accounts.demo_accounts() == []
        assert (await browser.get(3201, "/v1/instance")).json()["demo"] == {
            "mode": False, "autofill": False, "autoLogin": False}
        assert (await browser.post(3201, "/v1/auth/ticket", {"slot": "camera", "ticket": "x" * 43})).status_code == 404
        assert (await browser.get(3201, "/v1/demo/autofill", headers={"X-NVR-Autofill": "1"})).status_code == 404
        assert await env.gateway.issue_tickets(env.gateway.dashboards.current()) == {}
        assert (await browser.login(3100, "nvr", "nvrop", "nvr-pw")).status_code == 200
        for path in ("/v1/system/demo/start", "/v1/system/demo/stop", "/v1/system/demo/reset", "/v1/system/launch",
                     "/v1/system/arrange", "/v1/system/tickets"):
            response = await browser.post(3100, path, {}, slot="nvr")
            assert response.status_code == 404 and response.json()["code"] == "DEMO_DISABLED", path
        # Ordinary per-instance dashboards keep working without demo mode.
        assert (await browser.login(3201, "camera", "camop", "cam-pw")).status_code == 200
    finally:
        await browser.close()
        await env.gateway.topology.wait_idle()
        await env.gateway.feeds.close()
        env.close()
