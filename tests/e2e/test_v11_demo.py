"""v1.1 E2E Tests 1-11 against the running system in demo mode (`make demo`), in real Chrome.

Windows are opened and signed in by the Supervisor's launcher Chrome (one browser profile for
every dashboard). State is read from the real system (NVR control API, NVR /status, launcher
windows) and from Playwright Chrome pages signed in with real single-use tickets. Nothing is
mocked: enrollment, mTLS, P2 AES-256-GCM, TESLA (Δ=50 ms, d=2) and FFmpeg all run for real.
Test 11 restarts the system with DEMO_MODE=false and restores demo mode afterwards.
"""

from __future__ import annotations

import time

import httpx
import pytest
from playwright.sync_api import expect

from conftest import wait_for
from v11 import (
    LATENCY_SCRIPT, STATE_LOG_SCRIPT, Control, DashboardApi, StreamEvents, all_verified, demo_password,
    expected_keys, open_dashboard, port_listening, production_mode, require_demo, save, state_change_at,
)

pytestmark = [pytest.mark.v11]

PROPAGATION_LIMIT_MS = 500
FPS = 15
FRAGMENTS_PER_S = 5  # GOP 3 at 15 fps: one encrypted fMP4 fragment per 200 ms (NVR counts fragments)


@pytest.fixture(scope="module")
def control(system):
    api = require_demo(system)
    yield api
    api.close()


def now_ms() -> int:
    return int(time.time() * 1000)


def assert_run_ok(run: dict) -> None:
    failed = [(s["name"], s["status"], s["detail"]) for s in run["steps"] if s["status"] not in ("DONE", "SKIPPED")]
    assert run["status"] == "SUCCEEDED", (run["status"], failed)


def received(control: Control, camera_id: str) -> int:
    channel = control.nvr_channel(camera_id)
    return channel["received"] if channel else 0


def ensure_demo(control: Control, cameras: int, managers: int) -> dict:
    run, seconds = control.start_demo(cameras, managers)
    assert_run_ok(run)
    monitor = all_verified(control, cameras, managers)
    return {"run": run, "seconds": round(seconds, 1), "monitor": monitor}


# ---------------------------------------------------------------------- Test 1, 2: configurations

def test_01_one_camera_one_manager(control):
    result = ensure_demo(control, 1, 1)
    monitor = result["monitor"]
    keys = control.window_keys()
    assert keys == expected_keys(1, 1), keys
    assert monitor["totals"]["cameras"] == 1 and monitor["totals"]["managers"] == 1
    camera, manager = monitor["cameras"][0], monitor["managers"][0]
    assert camera["state"] == "PLAYING" and camera["encryption"] == "AES-256-GCM" and camera["tesla"] == "OK"
    assert manager["securityContext"] == "ESTABLISHED" and manager["activeStreams"] == 1
    wait_for(lambda: control.monitor()["totals"]["dashboardsAuthenticated"] == 4, 30, 1.0, "4 signed-in dashboards")
    save("test01", {"seconds": result["seconds"], "windows": keys, "camera": camera, "manager": manager})


def test_02_three_cameras_two_managers(control):
    result = ensure_demo(control, 3, 2)
    monitor = result["monitor"]
    keys = control.window_keys()
    assert keys == expected_keys(3, 2) and len(keys) == 7, keys
    assert monitor["totals"]["activeStreams"] == 6
    assert all(c["connectedManagers"] == 2 for c in monitor["cameras"])
    assert all(m["failures"] == 0 for m in monitor["managers"])
    save("test02", {"seconds": result["seconds"], "windows": keys, "totals": monitor["totals"]})


# ---------------------------------------------------------------------- Test 3: dynamic changes

def test_03_dynamic_configuration(control, system):
    ensure_demo(control, 2, 2)
    before = control.monitor()
    ids = {c["key"]: c["instanceId"] for c in before["cameras"] + before["managers"]}
    first = control.camera(1)
    manager_one = control.manager(1)
    rates = {}
    started, rx_before = time.monotonic(), received(control, first["instanceId"])

    # grow: cameras 2 -> 5, managers 2 -> 4 (Start Demo applies, registers and streams the new ones)
    grown = ensure_demo(control, 5, 4)
    monitor = grown["monitor"]
    after_grow = {c["key"]: c["instanceId"] for c in monitor["cameras"] + monitor["managers"]}
    assert all(after_grow[key] == value for key, value in ids.items()), "existing instances kept their IDs"
    assert control.window_keys() == expected_keys(5, 4)
    assert monitor["totals"]["activeStreams"] == 20
    first_after = control.camera(1)
    assert first_after["stateVersion"] == first["stateVersion"], "Camera 01 stream was not interrupted by the growth"
    rates["grow"] = (received(control, first["instanceId"]) - rx_before) / (time.monotonic() - started)
    assert rates["grow"] >= FRAGMENTS_PER_S * 0.8, rates
    assert control.manager(1)["keyGeneration"] is not None and control.manager(1)["connection"] == "READY"

    # shrink: cameras 5 -> 3, managers 4 -> 1 (highest indexes go)
    removed = {key: after_grow[key] for key in ("camera-04", "camera-05", "manager-02", "manager-03", "manager-04")}
    removed_ports = [control.settings.port_for("camera", 4), control.settings.port_for("camera", 5)] + [
        control.settings.port_for("manager", i) for i in (2, 3, 4)]
    passwords = {key: demo_password(system, key.replace("-", "_")) for key in removed}
    started, rx_before = time.monotonic(), received(control, first["instanceId"])
    control.apply(3, 1)
    rates["shrink"] = (received(control, first["instanceId"]) - rx_before) / (time.monotonic() - started)
    monitor = control.monitor()
    assert [c["instanceId"] for c in monitor["cameras"]] == [after_grow[f"camera-0{i}"] for i in (1, 2, 3)]
    assert [m["instanceId"] for m in monitor["managers"]] == [after_grow["manager-01"]]
    wait_for(lambda: not any(port_listening("127.0.0.1", port) for port in removed_ports), 30, 0.5,
             "removed dashboard listeners to close")
    wait_for(lambda: control.window_keys() == expected_keys(3, 1), 30, 1.0, "windows of removed instances to close")
    for key, password in passwords.items():
        slot = "camera" if key.startswith("camera") else "viewer"
        with pytest.raises(httpx.HTTPStatusError) as rejected:
            DashboardApi(system, system.config.ui_port, slot, key.replace("-", "_"), password)
        assert rejected.value.response.status_code in (401, 403), "the removed instance's demo account is disabled"
    camera_one = control.camera(1)
    assert camera_one["stateVersion"] == first["stateVersion"], "Camera 01 stream was not interrupted by the shrink"
    assert rates["shrink"] >= FRAGMENTS_PER_S * 0.8, rates
    all_verified(control, 3, 1)
    assert control.manager(1)["instanceId"] == manager_one["instanceId"]
    save("test03", {"grow": {"seconds": grown["seconds"], "activeStreams": 20}, "camera01NvrFps": rates,
                    "removedPorts": removed_ports, "keptIds": ids, "camera01StateVersion": first["stateVersion"]})


# ---------------------------------------------------------------------- Test 4: auto-login isolation

def test_04_auto_login_isolation(control, browser, system):
    ensure_demo(control, 2, 2)
    context = browser.new_context(viewport={"width": 1400, "height": 900})
    try:
        pages = {}
        for key in ("security", "nvr", "camera-01", "camera-02", "manager-01", "manager-02"):
            _, pages[key] = open_dashboard(browser, control, key, context)
        expected = {"security": "security_admin", "nvr": "nvr_admin", "camera-01": "camera_01",
                    "camera-02": "camera_02", "manager-01": "manager_01", "manager-02": "manager_02"}
        for key, page in pages.items():
            assert "login-ticket" not in page.url, "the ticket fragment is removed after use"
            page.reload()
            expect(page.locator(".session-bar")).to_have_attribute("data-session-user", expected[key], timeout=30_000)
        cookie_names = sorted({c["name"] for c in context.cookies()})
        assert len([n for n in cookie_names if n.startswith("__Host-nvr-i-")]) >= 6, cookie_names

        cameras = {c["key"]: c["instanceId"] for c in control.monitor()["cameras"]}
        other = pages["camera-01"].evaluate("(id) => fetch(`/v1/cameras/${id}`).then(r => r.status)", cameras["camera-02"])
        assert other in (403, 404), other
        managers = {m["key"]: m["instanceId"] for m in control.monitor()["managers"]}
        for key in ("manager-01", "manager-02"):
            own = pages[key].evaluate("() => fetch('/v1/viewer/status').then(r => r.json())")
            assert own["managerId"] == managers[key]

        pages["camera-01"].get_by_role("button", name="로그아웃").click()
        expect(pages["camera-01"].locator("form.login")).to_be_visible(timeout=15_000)
        pages["camera-02"].reload()
        expect(pages["camera-02"].locator(".session-bar")).to_have_attribute("data-session-user", "camera_02",
                                                                            timeout=30_000)

        url = control.tickets(["camera-01"])["camera-01"]
        ticket = url.split("#login-ticket=")[1]
        first = browser.new_context()
        second = browser.new_context()
        try:
            page = first.new_page()
            page.goto(url)
            expect(page.locator(".session-bar")).to_have_attribute("data-session-user", "camera_01", timeout=30_000)
            replay = second.new_page()
            replay.goto(url)
            expect(replay.locator("form.login")).to_be_visible(timeout=30_000)
            expect(replay.locator(".notice")).to_contain_text("자동 로그인 실패")
        finally:
            first.close()
            second.close()
        logs = "".join(p.read_text(errors="replace") for p in system.paths.log_dir.glob("*.log"))
        assert ticket not in logs, "a login ticket appeared in a log file"
        save("test04", {"cookies": cookie_names, "crossCameraStatus": other})
    finally:
        context.close()


# ---------------------------------------------------------------------- Test 5, 6, 7: pause / resume

def agent_stream(api: DashboardApi, camera_id: str) -> tuple[str | None, int]:
    agent = api.get(f"/v1/cameras/{camera_id}")["agent"]
    return agent["streamId"], agent["loops"]


def same_stream(before: tuple[str | None, int], after: tuple[str | None, int]) -> bool:
    """No restart other than a video loop (each loop opens a new stream and counts in `loops`)."""
    return after[0] == before[0] or after[1] > before[1]


def test_05_06_native_pause_and_resume(control, browser, system):
    ensure_demo(control, 2, 2)
    one, two = control.camera(1), control.camera(2)
    camera_id, other_id = one["instanceId"], two["instanceId"]
    camera_api = DashboardApi(system, control.settings.port_for("camera", 1), "camera", "camera_01")
    stream_at_open = agent_stream(camera_api, camera_id)
    camera_context, camera_page = open_dashboard(browser, control, "camera-01")
    manager_context, manager_page = open_dashboard(browser, control, "manager-01")
    results: dict = {}
    try:
        player = camera_page.locator("video.source-player[data-linked='true']")
        expect(player).to_be_visible(timeout=30_000)
        camera_page.wait_for_function("() => !document.querySelector('video.source-player').paused", timeout=30_000)
        time.sleep(2.0)
        assert same_stream(stream_at_open, agent_stream(camera_api, camera_id)), \
            "opening a second Camera 01 dashboard does not restart its stream"
        manager_tile = manager_page.locator(f".tile[data-camera='{camera_id}']")
        expect(manager_tile).to_have_attribute("data-feed-state", "playing", timeout=30_000)
        manager_page.evaluate(STATE_LOG_SCRIPT)
        agent_status = "(id) => fetch(`/v1/cameras/${id}`).then(r => r.json()).then(j => j.agent)"
        agent_before = camera_page.evaluate(agent_status, camera_id)
        nvr_before = control.nvr_channel(camera_id)
        stream_before = nvr_before["streamId"]
        failures_before = (nvr_before["tagFailures"], nvr_before["rejects"])
        other_version = two["stateVersion"]

        with StreamEvents(control.system) as stream:
            # ---- Test 5: pause on the Camera dashboard's own player
            clicked = camera_page.evaluate("() => { const t = Date.now(); document.querySelector('video.source-player').pause(); return t; }")
            paused = stream.wait(camera_id, "CAMERA_STREAM_PAUSED", clicked)
            shown = state_change_at(manager_page, camera_id, "PAUSED", clicked)
            results["pause"] = {"agentMs": paused["timestamp"] - clicked, "nvrDashboardMs": paused["receivedAtMs"] - clicked,
                                "managerDashboardMs": shown - clicked, "lastFrameSequence": paused["lastFrameSequence"],
                                "stateVersion": paused["stateVersion"]}
            assert shown - clicked < PROPAGATION_LIMIT_MS, results["pause"]
            expect(manager_tile.locator(".tile-overlay.state")).to_contain_text("PAUSED")

            time.sleep(1.5)  # drain: frames already sent finish TESLA verification (d = 2 intervals)
            rx1, chain1 = received(control, camera_id), control.nvr_status()["chain"]["interval"]
            frames1 = int(manager_tile.get_attribute("data-frames-presented"))
            other1 = received(control, other_id)
            time.sleep(3.0)
            rx2, chain2 = received(control, camera_id), control.nvr_status()["chain"]["interval"]
            frames2 = int(manager_tile.get_attribute("data-frames-presented"))
            other2 = received(control, other_id)
            row = control.camera(1)
            viewer = manager_page.evaluate("() => fetch('/v1/viewer/status').then(r => r.json())")
            channel = next(c for c in viewer["channels"] if c["cameraId"] == camera_id)
            results["paused"] = {"nvrReceivedDelta": rx2 - rx1, "managerFramesDelta": frames2 - frames1,
                                 "cameraFps": row["fps"], "cameraBitrateBps": row["bitrateBps"],
                                 "teslaIntervalsAdvanced": chain2 - chain1, "pendingDisclosures": channel["pending"],
                                 "otherCameraReceivedDelta": other2 - other1, "managerConnection": viewer["connection"]}
            assert rx2 - rx1 == 0 and frames2 - frames1 == 0, results["paused"]
            assert row["fps"] == 0 and row["bitrateBps"] == 0 and row["transmission"] == "ENABLED"
            assert chain2 - chain1 >= 40, "TESLA intervals and disclosures keep running (control traffic)"
            assert channel["pending"] == 0, "every fragment sent before the pause was disclosed and verified"
            assert viewer["connection"] == "READY" and row["connection"] == "CONNECTED"
            assert other2 - other1 >= FRAGMENTS_PER_S * 3 * 0.7, "the other camera keeps streaming"
            assert control.camera(2)["stateVersion"] == other_version and control.camera(2)["state"] == "PLAYING"

            # ---- Test 6: resume
            manager_page.evaluate(LATENCY_SCRIPT, camera_id)
            clicked = camera_page.evaluate("() => { const t = Date.now(); document.querySelector('video.source-player').play(); return t; }")
            resumed = stream.wait(camera_id, "CAMERA_STREAM_RESUMED", clicked)
            shown = state_change_at(manager_page, camera_id, "PLAYING", clicked)
            rx_resume = received(control, camera_id)
            wait_for(lambda: agent_stream(camera_api, camera_id)[0] not in (None, stream_before[:8]), 5, 0.05,
                     "the resumed stream to open")
            resumed_stream = agent_stream(camera_api, camera_id)
            time.sleep(2.0)
            rx_2s = received(control, camera_id)
            time.sleep(2.0)
            assert same_stream(resumed_stream, agent_stream(camera_api, camera_id)), \
                "another window following the resume does not restart the stream (no spurious SEEK)"
            samples = manager_page.evaluate("(t) => window.__latency.filter(s => s.at >= t)", clicked)
            nvr_after = control.nvr_channel(camera_id)
            agent = camera_page.evaluate(agent_status, camera_id)
            results["resume"] = {"agentMs": resumed["timestamp"] - clicked, "nvrDashboardMs": resumed["receivedAtMs"] - clicked,
                                 "managerDashboardMs": shown - clicked, "firstTwoSecondsFragments": rx_2s - rx_resume,
                                 "displayLatencyMs": {"max": max(s["ms"] for s in samples) if samples else None,
                                                      "count": len(samples)},
                                 "oldStreamId": stream_before, "newStreamId": nvr_after["streamId"],
                                 "oldKeyId": agent_before["keyId"], "newKeyId": agent["keyId"],
                                 "sequenceBeforePause": agent_before["lastFrameSequence"],
                                 "sequenceAfterResume4s": agent["lastFrameSequence"],
                                 "tagFailures": nvr_after["tagFailures"], "rejects": nvr_after["rejects"]}
            assert shown - clicked < PROPAGATION_LIMIT_MS, results["resume"]
            assert nvr_after["streamId"] != stream_before, "resume opens a new stream"
            assert agent["keyId"] and agent["keyId"] != agent_before["keyId"], "a new K_up, so no nonce is reused"
            assert agent["lastFrameSequence"] <= FRAGMENTS_PER_S * 8, "the sequence restarts at 0 under the new key"
            assert (nvr_after["tagFailures"], nvr_after["rejects"]) == failures_before, "no AEAD/nonce failures"
            assert rx_2s - rx_resume <= FRAGMENTS_PER_S * 2 * 1.3 + 2, "no burst of queued fragments after resume"
            assert rx_2s - rx_resume >= FRAGMENTS_PER_S, "transmission is back within the first second"
            assert samples and max(s["ms"] for s in samples) < 1500, "no stale pre-pause frame is shown"
        manager_page.screenshot(path=str(save("test05_06", results).with_suffix(".png")))
    finally:
        camera_api.close()
        camera_context.close()
        manager_context.close()


def test_07_manager_local_pause(control, browser):
    ensure_demo(control, 2, 2)
    camera_id = control.camera(1)["instanceId"]
    one_context, one = open_dashboard(browser, control, "manager-01")
    two_context, two = open_dashboard(browser, control, "manager-02")
    try:
        tile_one = one.locator(f".tile[data-camera='{camera_id}']")
        tile_two = two.locator(f".tile[data-camera='{camera_id}']")
        for tile in (tile_one, tile_two):
            expect(tile).to_have_attribute("data-feed-state", "playing", timeout=30_000)
        tile_one.locator("button.local-pause").click()
        expect(tile_one).to_have_attribute("data-local-paused", "true")
        time.sleep(0.5)
        frames_one, frames_two = int(tile_one.get_attribute("data-frames-presented")), int(tile_two.get_attribute("data-frames-presented"))
        rx = received(control, camera_id)
        time.sleep(3.0)
        delta_one = int(tile_one.get_attribute("data-frames-presented")) - frames_one
        delta_two = int(tile_two.get_attribute("data-frames-presented")) - frames_two
        delta_rx = received(control, camera_id) - rx
        assert delta_one == 0, "the paused Manager view is frozen"
        assert delta_two >= FPS * 3 * 0.6, "the other Manager keeps playing"
        assert delta_rx >= FRAGMENTS_PER_S * 3 * 0.7 and control.camera(1)["state"] == "PLAYING", "the Camera keeps sending"
        tile_one.locator("button.local-pause").click()
        expect(tile_one).to_have_attribute("data-local-paused", "false")
        time.sleep(2.0)
        resumed = int(tile_one.get_attribute("data-frames-presented")) - frames_one
        assert resumed >= FPS * 2 * 0.5, "the view resumes at the live edge"
        save("test07", {"pausedViewFrames": delta_one, "otherViewFrames": delta_two, "nvrReceived": delta_rx,
                        "framesAfterResume2s": resumed})
    finally:
        one_context.close()
        two_context.close()


# ---------------------------------------------------------------------- Test 8, 9: windows

def test_08_three_by_three_windows(control):
    ensure_demo(control, 3, 3)
    keys = control.window_keys()
    assert keys == expected_keys(3, 3) and len(keys) == 8
    presses = []
    for _ in range(2):
        results = control.launch()
        presses.append({k: v["result"] for k, v in results.items()})
        assert all(v["result"] in ("EXISTING", "RELOADED") for v in results.values()), results
        assert "nvr" not in results, "Launch All never opens another NVR dashboard"
    windows = control.windows()
    assert len(windows) == 8 and len({w["key"] for w in windows}) == 8
    save("test08", {"windows": keys, "presses": presses})


def test_09_close_and_reopen(control):
    ensure_demo(control, 3, 3)
    camera = control.camera(1)
    camera_id = camera["instanceId"]
    other_rx = received(control, control.camera(2)["instanceId"])
    assert control.close_window("camera-01") and control.close_window("manager-01")
    closed_at = time.monotonic()
    wait_for(lambda: control.camera(1)["state"] == "DISCONNECTED", 15, 0.25, "Camera 01 DISCONNECTED after closing")
    disconnected_s = time.monotonic() - closed_at
    rx = received(control, camera_id)
    time.sleep(2.0)
    assert received(control, camera_id) == rx, "a closed Camera dashboard stops its transmission"
    assert received(control, control.camera(2)["instanceId"]) > other_rx
    assert sorted(control.window_keys()) == sorted(set(expected_keys(3, 3)) - {"camera-01", "manager-01"})
    results = control.launch()
    assert results["camera-01"]["result"] == "OPENED" and results["manager-01"]["result"] == "OPENED"
    assert all(v["result"] in ("EXISTING", "RELOADED") for k, v in results.items() if k not in ("camera-01", "manager-01"))
    wait_for(lambda: control.camera(1)["state"] == "PLAYING", 30, 0.5, "Camera 01 PLAYING after reopening")
    all_verified(control, 3, 3)
    assert control.window_keys() == expected_keys(3, 3)
    save("test09", {"disconnectedAfterS": round(disconnected_s, 2), "relaunch": {k: v["result"] for k, v in results.items()}})


# ---------------------------------------------------------------------- Test 10: start / stop / start (+ reset)

def test_10_start_stop_start_reset(control):
    ensure_demo(control, 3, 3)
    stopped = control.stop_demo()
    assert_run_ok(stopped)
    monitor = control.monitor()
    assert all(c["transmission"] == "DISABLED" and c["state"] in ("STOPPED", "IDLE", "READY") for c in monitor["cameras"])
    rx = {c["instanceId"]: received(control, c["instanceId"]) for c in monitor["cameras"]}
    time.sleep(2.0)
    assert all(received(control, cid) == value for cid, value in rx.items()), "no frames after Stop Demo"
    topology = control.overview()["topology"]
    assert (topology["cameraCount"], topology["managerCount"]) == (3, 3), "Stop Demo keeps the configuration"
    assert "nvr" in control.window_keys(), "Stop Demo keeps the NVR dashboard"

    again = ensure_demo(control, 3, 3)

    reset = control.reset_demo()
    assert_run_ok(reset)
    monitor = control.monitor()
    assert all(c["transmission"] == "DISABLED" for c in monitor["cameras"])
    assert monitor["totals"]["dashboardsAuthenticated"] <= 1, "Reset Demo signs out every other demo session"
    assert all(m["registration"] == "ACTIVE" for m in monitor["managers"]), "permanent registrations are kept"
    final = ensure_demo(control, 3, 3)
    save("test10", {"restartSeconds": again["seconds"], "afterResetSeconds": final["seconds"],
                    "stop": [(s["name"], s["status"], s["detail"]) for s in stopped["steps"]],
                    "reset": [(s["name"], s["status"], s["detail"]) for s in reset["steps"]]})


# ---------------------------------------------------------------------- Test 11: production mode

def test_11_production_mode(control, system):
    headless = control.overview()["launcher"].get("headless", True)
    control.close()
    with production_mode(headless):
        settings = control.settings
        for port in (settings.security_port, settings.nvr_port, settings.port_for("camera", 1), settings.port_for("manager", 1)):
            identity = httpx.get(f"https://localhost:{port}/v1/instance", verify=system.tls, timeout=10).json()
            assert identity["demo"] == {"mode": False, "autofill": False, "autoLogin": False}, identity
        with pytest.raises(httpx.HTTPError):
            DashboardApi(system, settings.nvr_port, "nvr", "nvr_admin", demo_password(system, "nvr_admin"))
        operator = DashboardApi(system, settings.nvr_port, "nvr", "nvrop", system.password("nvrop"))
        try:
            for path in ("/v1/system/demo/start", "/v1/system/tickets", "/v1/system/launch"):
                response = operator.send("POST", path, {})
                assert response.status_code == 404 and response.json()["code"] in ("DEMO_DISABLED", "LAUNCHER_UNAVAILABLE"), (path, response.text)
            ticket = operator.client.post("/v1/auth/ticket", json={"slot": "nvr", "ticket": "x" * 43})
            assert ticket.status_code == 404
            autofill = operator.client.get("/v1/demo/autofill", headers={"X-NVR-Autofill": "1"})
            assert autofill.status_code == 404
            overview = operator.get("/v1/system/overview")
            assert overview["launcher"]["available"] is False and overview["settings"]["demoMode"] is False
            assert operator.send("PUT", "/v1/system/config", {"windowLayout": "auto"}).status_code == 200
        finally:
            operator.close()
        save("test11", {"identityDemo": identity["demo"], "launcher": overview["launcher"]})
