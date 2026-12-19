"""PRD acceptance tests on the running system: AT-01, AT-03, AT-11, AT-12 (first screen), AT-13, AT-19,
AT-20 (the cases without a share picker), AT-21, AT-22. Tab-share cases are in test_capture.py.

Everything is real: Supervisor-managed processes, mTLS, FFmpeg, P2 AES-GCM, TESLA P4. The live sockets are the
same ones the dashboards use. Each test restores the streaming state it changed. Results that need numbers are
also written to test-results/e2e/acceptance.json for TEST_REPORT.md.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import threading
import time
import uuid

import psutil
import pytest
from playwright.sync_api import expect

from conftest import (ACTIVE_SEND, Feed, Gateway, LiveRecorder, children, ensure_streaming, ensure_viewer_ready,
                      sample, wait_for)
from supervisor.procman import find_leftovers
from test_dashboards import LONG, VIDEO_TIMEOUT, field, login, open_page

YOUTUBE_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
FRAGMENTS_PER_S = 5
FIRST_SCREEN_TRIALS = 30  # PRD 7: first screen is evaluated over 30 independent connections
BLANK_AFTER_MS = 3000  # PRD 4.4: a tile is hidden after 3 s without a verified fragment


@pytest.fixture
def api(system):
    client = Gateway(system)
    for slot, username in (("camera", "camop"), ("nvr", "nvrop"), ("lab", "lab"), ("security", "secadmin")):
        client.login(slot, username)
    yield client
    client.close()


@pytest.fixture
def cameras(system):
    streaming = sorted(ensure_streaming(system), key=lambda c: c["index"])
    if len(streaming) < 3:
        pytest.skip("needs three enrolled cameras (run tests/e2e/test_dashboards.py first)")
    return streaming


@pytest.fixture
def viewers(system, api):
    managers = sorted(api.get("/v1/lab/topology")["managers"], key=lambda m: m["index"])[:2]
    for manager in managers:
        ensure_viewer_ready(system, manager["viewerUsername"])
    return [m["viewerUsername"] for m in managers]


def record_result(artifacts, name: str, value) -> None:
    path = artifacts / "acceptance.json"
    results = json.loads(path.read_text()) if path.exists() else {}
    results[name] = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **value}
    path.write_text(json.dumps(results, indent=2, ensure_ascii=False))


def camera(api: Gateway, camera_id: str) -> dict:
    return api.get(f"/v1/cameras/{camera_id}")


def stop(api: Gateway, camera_id: str) -> None:
    current = camera(api, camera_id)
    if current["agent"].get("sendState") in ACTIVE_SEND:
        response = api.send("POST", f"/v1/cameras/{camera_id}/stop", "camera",
                            {"sourceRevision": current["source"]["revision"]})
        assert response.status_code == 200, response.text


def set_mp4(api: Gateway, camera_id: str, asset_id: str) -> int:
    revision = camera(api, camera_id)["source"]["revision"]
    response = api.send("PUT", f"/v1/cameras/{camera_id}/source", "camera",
                        {"revision": revision, "type": "MP4", "assetId": asset_id, "loop": True})
    assert response.status_code == 200, response.text
    return response.json()["sourceRevision"]


def start(api: Gateway, camera_id: str) -> None:
    revision = camera(api, camera_id)["source"]["revision"]
    response = api.send("POST", f"/v1/cameras/{camera_id}/start", "camera", {"sourceRevision": revision})
    assert response.status_code == 202, response.text
    wait_for(lambda: camera(api, camera_id)["agent"].get("sendState") == "STREAMING", 60,
             message=f"camera {camera_id[:8]} streaming")


def restore_mp4(api: Gateway, camera_id: str, asset_id: str) -> None:
    current = camera(api, camera_id)
    if current["source"]["type"] == "MP4" and current["source"]["assetId"] == asset_id \
            and current["agent"].get("sendState") == "STREAMING":
        return
    stop(api, camera_id)
    if current["source"]["type"] != "MP4" or current["source"]["assetId"] != asset_id:
        set_mp4(api, camera_id, asset_id)
    start(api, camera_id)


def max_gap_ms(feed: Feed, start_ms: int, end_ms: int) -> int:
    times = [start_ms] + [f["receivedMs"] for f in feed.media() if start_ms <= f["receivedMs"] <= end_ms] + [end_ms]
    return max(b - a for a, b in zip(times, times[1:]))


def assert_kept_playing(feed: Feed, start_ms: int, end_ms: int) -> dict:
    count = len([f for f in feed.media() if start_ms <= f["receivedMs"] <= end_ms])
    expected = (end_ms - start_ms) / 1000 * FRAGMENTS_PER_S
    gap = max_gap_ms(feed, start_ms, end_ms)
    assert gap < BLANK_AFTER_MS, f"{feed.name}: {gap} ms without a verified fragment"
    assert count >= 0.9 * expected, f"{feed.name}: {count} fragments, expected about {expected:.0f}"
    return {"fragments": count, "expected": round(expected), "maxGapMs": gap}


def now_ms() -> int:
    return int(time.time() * 1000)


# ------------------------------------------------------------------ AT-01

def test_at01_topology_3_2_to_5_3_to_3_2_with_real_agents(system, api, cameras, viewers, artifacts):
    before = api.get("/v1/lab/topology")
    base_cameras, base_managers = len(before["cameras"]), len(before["managers"])
    retained_sources = {c["id"]: camera(api, c["id"])["source"] for c in before["cameras"]}

    def no_orphans() -> None:
        registry = children(system)
        expected = set(registry.values())
        found = {p.pid for p in find_leftovers(system.paths.root)}
        supervisor = json.loads((system.paths.run_dir / "children.json").read_text())["supervisor"]
        assert found - {supervisor} == expected, (found, registry)
        for proc in psutil.process_iter(["name", "ppid", "cmdline"]):
            if proc.info["name"] == "ffmpeg" and str(system.paths.root) in " ".join(proc.info["cmdline"] or []):
                assert proc.info["ppid"] in expected, f"orphan ffmpeg {proc.pid}"

    def run(body: dict, key: str | None = None) -> dict:
        response = api.send("PUT", "/v1/lab/topology", "lab", body, key=key)
        assert response.status_code == 202, response.text
        return response.json()

    def finished(job_id: str) -> dict:
        return wait_for(lambda: (lambda j: j if j["status"] != "RUNNING" else None)(
            api.get(f"/v1/lab/jobs/{job_id}")), 120, message=f"job {job_id}")

    no_orphans()
    grow = {"cameraCount": base_cameras + 2, "managerCount": base_managers + 1, "removeIds": [],
            "revision": before["revision"], "dryRun": False}
    key = str(uuid.uuid4())
    first = run(grow, key)
    replay = run(grow, key)
    assert replay == first, "the same request (same Idempotency-Key) must replay, not apply twice"
    job = finished(first["jobId"])
    assert job["status"] == "SUCCEEDED", job
    stale = api.send("PUT", "/v1/lab/topology", "lab", grow)
    assert stale.status_code == 409 and stale.json()["code"] == "REVISION_CONFLICT", stale.text

    grown = api.get("/v1/lab/topology")
    ids = [c["id"] for c in grown["cameras"]] + [m["id"] for m in grown["managers"]]
    assert len(grown["cameras"]) == base_cameras + 2 and len(grown["managers"]) == base_managers + 1
    assert len(ids) == len(set(ids)), "duplicate instance IDs"
    old_ids = {c["id"] for c in before["cameras"]} | {m["id"] for m in before["managers"]}
    assert old_ids <= set(ids), "existing instances must keep their IDs"
    new_cameras = [c["id"] for c in grown["cameras"] if c["id"] not in old_ids]
    new_managers = [m for m in grown["managers"] if m["id"] not in old_ids]
    wait_for(lambda: all(f"camera:{i}" in children(system) for i in new_cameras)
             and all(f"manager:{m['id']}" in children(system) for m in new_managers), 60, message="new agents")
    no_orphans()

    # New Managers are not approved: no registration, no access, no grant until Security decides.
    overview = api.get("/v1/security/overview")
    for manager in new_managers:
        viewer = Gateway(system)
        try:
            viewer.login("viewer", manager["viewerUsername"])
            status = viewer.get("/v1/viewer/status")
        finally:
            viewer.close()
        assert status["registration"]["status"] != "ACTIVE" and status["access"]["status"] == "NONE", status
        assert not [g for g in overview["grants"] if g["manager_id"] == manager["id"]]
    for camera_id, source in retained_sources.items():
        kept = camera(api, camera_id)
        assert kept["source"] == source and kept["agent"]["sendState"] == "STREAMING", kept

    shrink = {"cameraCount": base_cameras, "managerCount": base_managers,
              "removeIds": new_cameras + [m["id"] for m in new_managers],
              "revision": grown["revision"], "dryRun": False}
    removed_pids = {children(system)[f"camera:{i}"] for i in new_cameras} | \
                   {children(system)[f"manager:{m['id']}"] for m in new_managers}
    key = str(uuid.uuid4())
    first = run(shrink, key)
    assert run(shrink, key) == first
    job = finished(first["jobId"])
    assert job["status"] == "SUCCEEDED", job
    wait_for(lambda: not any(psutil.pid_exists(pid) and psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
                             for pid in removed_pids), 30, message="removed agents to exit")
    after = api.get("/v1/lab/topology")
    assert len(after["cameras"]) == base_cameras and len(after["managers"]) == base_managers
    assert {c["id"] for c in after["cameras"]} == set(retained_sources)
    no_orphans()
    for camera_id, source in retained_sources.items():
        kept = camera(api, camera_id)
        assert kept["source"] == source and kept["agent"]["sendState"] == "STREAMING", kept
    for username in viewers:
        assert ensure_viewer_ready(system, username)["access"]["status"] == "APPROVED"
    record_result(artifacts, "AT-01", {"from": [base_cameras, base_managers],
                                       "to": [base_cameras + 2, base_managers + 1],
                                       "removedPids": sorted(removed_pids), "orphans": 0})


# ------------------------------------------------------------------ AT-03

def test_at03_replace_one_stop_one_others_keep_playing(system, api, cameras, viewers, artifacts):
    keep, replaced, stopped = cameras[:3]
    original_asset = replaced["source"]["assetId"]
    recorder = LiveRecorder(system)
    feeds: dict[tuple[str, str], Feed] = {}
    for entry in (keep, replaced, stopped):
        feeds[("nvr", entry["id"])] = recorder.add(f"nvr/{entry['index']}", "nvrop", entry["id"], "nvr")
        for username in viewers:
            feeds[(username, entry["id"])] = recorder.add(f"{username}/{entry['index']}", username, entry["id"],
                                                          "manager")
    try:
        with recorder:
            time.sleep(3)
            began = now_ms()
            stop(api, replaced["id"])
            asset = api.upload(replaced["id"], sample(system, replaced["index"] + 1), "replacement.mp4")
            assert asset.status_code == 201, asset.text
            set_mp4(api, replaced["id"], asset.json()["assetId"])
            start(api, replaced["id"])
            new_stream = camera(api, replaced["id"])["agent"]["streamId"]
            changed = now_ms()
            stop(api, stopped["id"])
            stopped_at = now_ms()
            time.sleep(10)
            ended = now_ms()

        result = {"kept": {}, "replaced": {}, "stopped": {}}
        for (who, camera_id), feed in feeds.items():
            if camera_id == keep["id"]:
                result["kept"][feed.name] = assert_kept_playing(feed, began, ended)
            elif camera_id == stopped["id"]:
                late = [f for f in feed.media() if f["receivedMs"] > stopped_at + 1500]
                assert not late, f"{feed.name}: {len(late)} fragments after stop"
                result["stopped"][feed.name] = {"afterStop": 0}
            else:
                fresh = [f for f in feed.media(changed) if f["streamId"].startswith(new_stream)]
                assert fresh, f"{feed.name} never showed the new input stream"
                first_new = next(i for i, f in enumerate(feed.frames) if f["streamId"].startswith(new_stream))
                old = {f["streamId"] for f in feed.frames[:first_new]}
                assert not [f for f in feed.frames[first_new:] if f["streamId"] in old], \
                    f"{feed.name}: fragments of the replaced input after the new stream began"
                result["replaced"][feed.name] = {"newStreamFragments": len(fresh)}

        # The approved Managers show exactly the fragments the NVR verified (same streamId/seq -> same bytes).
        nvr = {(f["streamId"], f["seq"]): f["digest"] for f in feeds[("nvr", replaced["id"])].frames}
        for username in viewers:
            pairs = [(f["streamId"], f["seq"], f["digest"]) for f in feeds[(username, replaced["id"])].frames
                     if (f["streamId"], f["seq"]) in nvr]
            assert len(pairs) >= 20, (username, len(pairs))
            assert all(nvr[(s, q)] == digest for s, q, digest in pairs), f"{username}: content differs from NVR"
            result["replaced"][f"{username}-matching"] = len(pairs)
        record_result(artifacts, "AT-03", result)
    finally:
        restore_mp4(api, replaced["id"], original_asset)
        ensure_streaming(system)


# ------------------------------------------------------------------ AT-11

def test_at11_slow_subscriber_and_killed_camera(system, api, cameras, viewers, artifacts):
    first, second, victim = cameras[:3]
    viewer = viewers[0]
    viewer_api = Gateway(system)
    viewer_api.login("viewer", viewer)
    nvr_pid = children(system)["nvr"]
    rss_before = psutil.Process(nvr_pid).memory_info().rss

    def nvr_channel(camera_id: str) -> dict:
        return next(c for c in api.get("/v1/nvr/status")["channels"] if c["cameraId"] == camera_id)

    def manager_channel(camera_id: str) -> dict:
        return next(c for c in viewer_api.get("/v1/viewer/status")["channels"] if c["cameraId"] == camera_id)

    dropped_before = nvr_channel(first["id"])["dropped"]
    queue_dropped_before = manager_channel(first["id"])["queueDropped"]
    recorder = LiveRecorder(system)
    normal = [recorder.add(f"nvr/{c['index']}", "nvrop", c["id"], "nvr") for c in (first, second)] + \
             [recorder.add(f"{viewer}/{c['index']}", viewer, c["id"], "manager") for c in (first, second)]
    recorder.add("slow nvr", "nvrop", first["id"], "nvr", read=False)
    recorder.add("slow manager", viewer, first["id"], "manager", read=False)
    try:
        with recorder:
            began = now_ms()
            time.sleep(2)
            victim_pid = children(system)[f"camera:{victim['id']}"]
            encoders = psutil.Process(victim_pid).children(recursive=True)
            killed = time.monotonic()
            os.kill(victim_pid, signal.SIGKILL)
            wait_for(lambda: not nvr_channel(victim["id"])["online"], 15, 0.2, "NVR OFFLINE alarm")
            nvr_alarm_s = time.monotonic() - killed

            def security_offline():
                states = api.get("/v1/security/overview")["cameraStates"]
                state = next((s for s in states if s["camera_id"] == victim["id"]), None)
                return state and state["connection"] == "OFFLINE"

            wait_for(security_offline, 15, 0.5, "Security OFFLINE alarm")
            security_alarm_s = time.monotonic() - killed
            time.sleep(max(0.0, 25 - (time.monotonic() - killed)))
            ended = now_ms()
            dropped = nvr_channel(first["id"])["dropped"] - dropped_before
            queue_dropped = manager_channel(first["id"])["queueDropped"] - queue_dropped_before
        rss_after = psutil.Process(nvr_pid).memory_info().rss

        assert nvr_alarm_s <= 15 and security_alarm_s <= 15, (nvr_alarm_s, security_alarm_s)
        assert dropped > 0, "the NVR live queue of the slow subscriber never dropped (queue bound not exercised)"
        assert queue_dropped > 0, "the Manager relay queue of the slow subscriber never dropped"
        kept = {feed.name: assert_kept_playing(feed, began, ended) for feed in normal}
        assert rss_after - rss_before < 64 << 20, (rss_before, rss_after)
        wait_for(lambda: not any(p.is_running() and p.status() != psutil.STATUS_ZOMBIE for p in encoders), 10,
                 message="the killed agent's FFmpeg to exit")
        restarted = wait_for(lambda: (lambda pid: pid if pid and pid != victim_pid else None)(
            children(system).get(f"camera:{victim['id']}")), 30, message="Supervisor to restart the camera agent")
        record_result(artifacts, "AT-11", {
            "nvrAlarmS": round(nvr_alarm_s, 2), "securityAlarmS": round(security_alarm_s, 2),
            "slowNvrDropped": dropped, "slowManagerDropped": queue_dropped, "kept": kept,
            "nvrRssBefore": rss_before, "nvrRssAfter": rss_after, "restartedPid": restarted,
            "orphanEncoders": 0})
    finally:
        viewer_api.close()
        ensure_streaming(system)


# ------------------------------------------------------------------ AT-12 (first screen)

def test_at12_first_screen_after_approved_connect(system, browser, cameras, viewers, artifacts):
    context, page = open_page(browser, system.base, "/manager")
    try:
        viewer = page.locator("section.viewer")
        login(viewer, viewers[0], system.password(viewers[0]))
        expect(field(viewer, "연결 상태").get_by_text("READY")).to_be_visible(timeout=LONG)
        viewer.get_by_role("button", name="9분할").click()
        playing = viewer.locator('.tile[data-feed-state="playing"]')
        expect(playing).to_have_count(len(cameras), timeout=VIDEO_TIMEOUT)
        durations = []
        for _ in range(FIRST_SCREEN_TRIALS):
            viewer.get_by_role("button", name="연결 해제").click()
            expect(field(viewer, "연결 상태").get_by_text("DISCONNECTED")).to_be_visible(timeout=LONG)
            expect(playing).to_have_count(0, timeout=LONG)
            began = time.monotonic()
            viewer.get_by_role("button", name="NVR 연결").click()
            page.wait_for_function(
                "n => document.querySelectorAll('section.viewer .tile[data-feed-state=\"playing\"]').length >= n",
                arg=len(cameras), polling="raf", timeout=VIDEO_TIMEOUT)
            durations.append(time.monotonic() - began)
        ordered = sorted(durations)
        p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
        record_result(artifacts, "AT-12-first-screen", {
            "trials": len(durations), "secondsSorted": [round(d, 3) for d in ordered],
            "p50": round(ordered[len(ordered) // 2], 3), "p95": round(p95, 3)})
        assert p95 <= 3.0, ordered
    finally:
        context.close()


# ------------------------------------------------------------------ AT-13

def test_at13_lab_operator_cannot_escalate_and_bad_inputs_stay_local(system, api, cameras, artifacts):
    lab = Gateway(system)
    lab.login("lab", "lab")
    refused = {}
    try:
        for method, path in (("GET", "/v1/security/overview"), ("GET", "/v1/nvr/status"), ("GET", "/v1/cameras"),
                             ("GET", "/v1/viewer/status")):
            response = lab.client.request(method, path)
            refused[path] = response.status_code
            assert response.status_code in (401, 403), (path, response.status_code)
        fake = str(uuid.uuid4())
        for path in (f"/v1/security/registrations/{fake}/decision", f"/v1/access-requests/{fake}/decision",
                     f"/v1/grants/{fake}/revoke", "/v1/security/assignments"):
            response = lab.client.post(path, json={"decision": "APPROVE", "reason": "lab"},
                                       headers={"X-CSRF-Token": lab.csrf["lab"], "Idempotency-Key": str(uuid.uuid4())})
            refused[path] = response.status_code
            assert response.status_code in (401, 403), (path, response.status_code)
    finally:
        lab.close()

    target = cameras[0]
    before = camera(api, target["id"])
    recorder = LiveRecorder(system)
    feeds = [recorder.add(f"nvr/{c['index']}", "nvrop", c["id"], "nvr") for c in cameras[:3]]
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    connections: list = []

    def accept() -> None:
        while not stop_listening.is_set():
            try:
                connections.append(listener.accept()[0])
            except OSError:
                continue

    stop_listening = threading.Event()
    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    rejected = {}
    try:
        with recorder:
            began = now_ms()
            for url in (f"https://127.0.0.1:{port}/watch?v=dQw4w9WgXcQ",
                        f"https://youtube.com@127.0.0.1:{port}/watch?v=dQw4w9WgXcQ",
                        "https://www.youtube.com.evil.example/watch?v=dQw4w9WgXcQ",
                        "http://www.youtube.com/watch?v=dQw4w9WgXcQ", "https://www.youtube.com/watch?v=short",
                        "javascript:alert(1)"):
                response = api.send("PUT", f"/v1/cameras/{target['id']}/source", "camera",
                                    {"revision": before["source"]["revision"], "type": "YOUTUBE", "youtubeUrl": url})
                rejected[url] = response.status_code
                assert response.status_code == 422 and response.json()["code"] == "INVALID_URL", (url, response.text)
            clip = sample(system, 1).read_bytes()
            broken = system.paths.var / "tmp" / "at13-truncated.mp4"
            broken.parent.mkdir(parents=True, exist_ok=True)
            for name, data in (("truncated.mp4", clip[: len(clip) // 3]), ("random.mp4", os.urandom(256 << 10))):
                broken.write_bytes(data)
                response = api.upload(target["id"], broken, name)
                rejected[name] = response.status_code
                assert response.status_code == 422 and response.json()["code"] == "INVALID_MEDIA", response.text
            broken.unlink(missing_ok=True)
            time.sleep(3)
            ended = now_ms()
        assert not connections, "the server contacted a URL given as camera input"
        after = camera(api, target["id"])
        assert after["source"] == before["source"] and after["agent"]["sendState"] == "STREAMING"
        kept = {feed.name: assert_kept_playing(feed, began, ended) for feed in feeds}
        record_result(artifacts, "AT-13", {"labRefused": refused, "inputRejected": rejected,
                                           "outboundConnections": 0, "kept": kept})
    finally:
        stop_listening.set()
        thread.join(2)
        listener.close()


# ------------------------------------------------------------------ AT-22

def test_at22_capture_ids_bound_mixed_fields_and_stale_revisions(system, api, cameras, artifacts):
    other, keeper, target = cameras[:3]
    original_asset = target["source"]["assetId"]
    recorder = LiveRecorder(system)
    feeds = [recorder.add(f"nvr/{c['index']}", "nvrop", c["id"], "nvr") for c in (other, keeper)]
    outcomes = {}
    try:
        with recorder:
            began = now_ms()
            stop(api, target["id"])
            revision = camera(api, target["id"])["source"]["revision"]
            response = api.send("PUT", f"/v1/cameras/{target['id']}/source", "camera",
                                {"revision": revision, "type": "YOUTUBE", "youtubeUrl": YOUTUBE_URL})
            assert response.status_code == 200, response.text
            revision = response.json()["sourceRevision"]
            issued = api.send("POST", f"/v1/cameras/{target['id']}/capture-sessions", "camera",
                              {"type": "YOUTUBE", "sourceRevision": revision})
            assert issued.status_code == 201, issued.text
            capture_id = issued.json()["captureId"]

            def expect_error(name, response, status, code):
                outcomes[name] = f"{response.status_code} {response.json().get('code')}"
                assert response.status_code == status and response.json()["code"] == code, (name, response.text)

            other_account = Gateway(system)
            other_session = Gateway(system)
            try:
                other_account.login("camera", "camop2")
                other_session.login("camera", "camop")
                body = {"sourceRevision": revision, "captureId": capture_id}
                expect_error("other account", other_account.send(
                    "POST", f"/v1/cameras/{target['id']}/start", "camera", body), 403, "CAPTURE_REJECTED")
                expect_error("other browser session", other_session.send(
                    "POST", f"/v1/cameras/{target['id']}/start", "camera", body), 403, "CAPTURE_REJECTED")
            finally:
                other_account.close()
                other_session.close()
            expect_error("other camera (MP4)", api.send("POST", f"/v1/cameras/{other['id']}/start", "camera",
                                                        {"sourceRevision": camera(api, other["id"])["source"]["revision"],
                                                         "captureId": capture_id}), 422, "MIXED_FIELDS")
            expect_error("mixed YouTube+asset", api.send(
                "PUT", f"/v1/cameras/{target['id']}/source", "camera",
                {"revision": revision, "type": "YOUTUBE", "youtubeUrl": YOUTUBE_URL, "assetId": original_asset}),
                422, "MIXED_FIELDS")
            expect_error("mixed MP4+url", api.send(
                "PUT", f"/v1/cameras/{target['id']}/source", "camera",
                {"revision": revision, "type": "MP4", "assetId": original_asset, "youtubeUrl": YOUTUBE_URL}),
                422, "MIXED_FIELDS")
            expect_error("old revision source", api.send(
                "PUT", f"/v1/cameras/{target['id']}/source", "camera",
                {"revision": revision - 1, "type": "MP4", "assetId": original_asset, "loop": True}),
                409, "REVISION_CONFLICT")
            expect_error("old revision capture session", api.send(
                "POST", f"/v1/cameras/{target['id']}/capture-sessions", "camera",
                {"type": "YOUTUBE", "sourceRevision": revision - 1}), 409, "REVISION_CONFLICT")
            expect_error("old revision start", api.send(
                "POST", f"/v1/cameras/{target['id']}/start", "camera",
                {"sourceRevision": revision - 1, "captureId": capture_id}), 409, "REVISION_CONFLICT")
            new_revision = set_mp4(api, target["id"], original_asset)
            response = api.send("PUT", f"/v1/cameras/{target['id']}/source", "camera",
                                {"revision": new_revision, "type": "YOUTUBE", "youtubeUrl": YOUTUBE_URL})
            assert response.status_code == 200, response.text
            expect_error("captureId after an input change", api.send(
                "POST", f"/v1/cameras/{target['id']}/start", "camera",
                {"sourceRevision": response.json()["sourceRevision"], "captureId": capture_id}),
                403, "CAPTURE_REJECTED")
            assert camera(api, target["id"])["agent"].get("sendState") not in ACTIVE_SEND
            time.sleep(2)
            ended = now_ms()
        kept = {feed.name: assert_kept_playing(feed, began, ended) for feed in feeds}
        record_result(artifacts, "AT-22", {"rejected": outcomes, "kept": kept})
    finally:
        restore_mp4(api, target["id"], original_asset)


# ------------------------------------------------------------------ AT-19 / AT-21 (Camera dashboard)

@pytest.fixture
def camera_page(browser, system):
    context, page = open_page(browser, system.base, "/camera")
    login(page, "camop", system.password("camop"))
    yield page
    context.close()


def input_radios(page):
    return page.get_by_role("radiogroup", name="입력 유형").get_by_role("radio")


def apply_youtube(page, confirm: bool | None, url: str = YOUTUBE_URL) -> None:
    """Selects YouTube and applies the URL; `confirm` answers the stop-and-change dialog (None: no dialog)."""
    input_radios(page).filter(has_text="YouTube").click()
    page.get_by_label("YouTube 주소").fill(url)
    page.get_by_role("button", name="입력 적용").click()
    if confirm is None:
        return
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("송신을 중지하고 입력을 변경할까요?", timeout=LONG)
    dialog.get_by_role("button", name="중지 후 변경" if confirm else "취소").click()
    expect(dialog).to_be_hidden(timeout=LONG)


def test_at19_two_inputs_one_selected_and_settings_kept(system, api, cameras, camera_page, artifacts):
    page = camera_page
    first, second = cameras[:2]
    original_asset = second["source"]["assetId"]
    first_before = camera(api, first["id"])
    try:
        page.goto(f"/camera?id={first['id']}")
        radios = input_radios(page)
        expect(radios).to_have_count(2, timeout=LONG)
        expect(radios).to_have_text(["MP4 파일", "YouTube"])
        expect(page.locator('[role=radio][aria-checked="true"]')).to_have_count(1)
        radios.filter(has_text="YouTube").click()
        expect(page.locator('[role=radio][aria-checked="true"]')).to_have_text("YouTube")
        radios.filter(has_text="MP4 파일").click()
        expect(page.locator('[role=radio][aria-checked="true"]')).to_have_text("MP4 파일")

        page.goto(f"/camera?id={second['id']}")
        expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
        apply_youtube(page, confirm=True)
        expect(page.get_by_text("YouTube 입력을 적용했습니다.")).to_be_visible(timeout=LONG)

        for _ in range(2):
            page.goto(f"/camera?id={first['id']}")
            expect(page.get_by_text("현재 적용된 입력:")).to_contain_text("MP4", timeout=LONG)
            expect(page.locator('[role=radio][aria-checked="true"]')).to_have_text("MP4 파일")
            expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
            page.goto(f"/camera?id={second['id']}")
            expect(page.get_by_text("현재 적용된 입력:")).to_contain_text("YOUTUBE", timeout=LONG)
            expect(page.locator('[role=radio][aria-checked="true"]')).to_have_text("YouTube")
            expect(page.get_by_text("영상 ID")).to_contain_text("dQw4w9WgXcQ")

        first_after, second_after = camera(api, first["id"]), camera(api, second["id"])
        assert first_after["source"] == first_before["source"], "camera 1 input changed"
        assert first_after["agent"]["sendState"] == "STREAMING"
        assert second_after["source"]["type"] == "YOUTUBE" and second_after["source"]["videoId"] == "dQw4w9WgXcQ"
        assert second_after["agent"].get("sendState") not in ACTIVE_SEND
        channels = {c["cameraId"]: c for c in api.get("/v1/nvr/status")["channels"]}
        assert channels[first["id"]]["online"], "camera 1 channel lost its stream"
        assert channels[second["id"]]["streamId"] is None, "camera 2 still has a stream after switching to YouTube"
        stream_ids = [c["streamId"] for c in channels.values() if c["streamId"]]
        assert len(stream_ids) == len(set(stream_ids)), "two channels share a stream"
        page.screenshot(path=str(artifacts / "at19-camera2-youtube.png"), full_page=True)
        record_result(artifacts, "AT-19", {"choices": ["MP4 파일", "YouTube"], "selected": 1,
                                           "camera1": first_after["source"], "camera2": second_after["source"]})
    finally:
        restore_mp4(api, second["id"], original_asset)


def test_at20_invalid_url_and_unsupported_browser_send_nothing(system, api, cameras, browser, artifacts):
    """The AT-20 cases that need no share picker; the picker cases are in test_capture.py."""
    target = cameras[2]
    original_asset = target["source"]["assetId"]
    before = camera(api, target["id"])
    context, page = open_page(browser, system.base, f"/camera?id={target['id']}")
    try:
        login(page, "camop", system.password("camop"))
        expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
        apply_youtube(page, confirm=None, url="https://evil.example/watch?v=dQw4w9WgXcQ")
        expect(page.get_by_text("INVALID_URL")).to_be_visible(timeout=LONG)
        expect(page.get_by_role("dialog")).to_have_count(0)
        after = camera(api, target["id"])
        assert after["source"] == before["source"], "a rejected URL must not change the input"
        assert after["agent"]["sendState"] == "STREAMING" and after["agent"]["streamId"] == before["agent"]["streamId"]
    finally:
        context.close()

    # A Chromium without the Capture Handle API (< 102) must refuse to share before any send.
    context = browser.new_context(base_url=system.base, viewport={"width": 1500, "height": 1000})
    context.add_init_script("delete MediaStreamTrack.prototype.getCaptureHandle;")
    try:
        stop(api, target["id"])
        revision = camera(api, target["id"])["source"]["revision"]
        response = api.send("PUT", f"/v1/cameras/{target['id']}/source", "camera",
                            {"revision": revision, "type": "YOUTUBE", "youtubeUrl": YOUTUBE_URL})
        assert response.status_code == 200, response.text
        page = context.new_page()
        page.goto(f"/camera?id={target['id']}")
        login(page, "camop", system.password("camop"))
        expect(page.get_by_text("CAPTURE_UNSUPPORTED")).to_be_visible(timeout=LONG)
        page.get_by_role("button", name="재생 탭 열기").click()
        expect(page.get_by_role("button", name="탭 공유 시작")).to_be_disabled(timeout=LONG)
        expect(page.get_by_role("button", name="확인 후 송신 시작")).to_be_disabled()
        idle = camera(api, target["id"])["agent"]
        assert idle.get("sendState") not in ACTIVE_SEND, idle
        channel = {c["cameraId"]: c for c in api.get("/v1/nvr/status")["channels"]}[target["id"]]
        assert channel["streamId"] is None, "nothing may reach the NVR without an approved share"
        record_result(artifacts, "AT-20-auto", {"invalidUrl": "INVALID_URL, input and stream unchanged",
                                                "unsupportedBrowser": "CAPTURE_UNSUPPORTED, share disabled, 0 sent"})
    finally:
        context.close()
        restore_mp4(api, target["id"], original_asset)


def test_at21_switch_while_sending_cancel_then_confirm(system, api, cameras, viewers, camera_page, artifacts):
    page = camera_page
    target = cameras[1]
    original_asset = target["source"]["assetId"]
    recorder = LiveRecorder(system)
    feeds = [recorder.add("nvr", "nvrop", target["id"], "nvr")] + \
            [recorder.add(username, username, target["id"], "manager") for username in viewers]
    try:
        with recorder:
            page.goto(f"/camera?id={target['id']}")
            expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
            before = camera(api, target["id"])

            apply_youtube(page, confirm=False)
            expect(page.get_by_text("입력 변경을 취소했습니다")).to_be_visible(timeout=LONG)
            cancelled = camera(api, target["id"])
            assert cancelled["source"] == before["source"], "cancel must keep the original input"
            assert cancelled["agent"]["sendState"] == "STREAMING" and cancelled["agent"]["keyId"] == before["agent"]["keyId"]

            apply_youtube(page, confirm=True)
            expect(page.get_by_text("YouTube 입력을 적용했습니다.")).to_be_visible(timeout=LONG)
            stopped_at = now_ms()
            assert camera(api, target["id"])["agent"].get("sendState") not in ACTIVE_SEND

            input_radios(page).filter(has_text="MP4 파일").click()
            page.get_by_role("button", name="입력 적용").click()
            expect(page.get_by_text("MP4 입력을 적용했습니다.")).to_be_visible(timeout=LONG)
            page.get_by_role("button", name="송신 시작").click()
            expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
            after = camera(api, target["id"])
            time.sleep(8)

        assert after["agent"]["streamId"] != before["agent"]["streamId"], "new streamID expected"
        assert after["agent"]["keyId"] != before["agent"]["keyId"], "new ingest key expected"
        result = {"oldKey": before["agent"]["keyId"], "newKey": after["agent"]["keyId"]}
        for feed in feeds:
            new_frames = [i for i, f in enumerate(feed.frames) if f["receivedMs"] > stopped_at]
            assert new_frames, f"{feed.name}: nothing after the switch"
            first_new = new_frames[0]
            old_streams = {f["streamId"] for f in feed.frames[:first_new]}
            late_old = [f for f in feed.frames[first_new:] if f["streamId"] in old_streams]
            assert not late_old, f"{feed.name}: {len(late_old)} fragments of the old streamID after the switch"
            assert feed.frames[first_new]["kind"] == "init", f"{feed.name}: new stream must start with its init"
            entry = {"oldStreamAfterSwitch": 0, "newStreamInit": True}
            if feed.view == "manager":
                qs = [f["q"] for f in feed.frames]
                assert all(b > a for a, b in zip(qs, qs[1:])), f"{feed.name}: q not strictly increasing"
                entry["qReuse"] = 0
            result[feed.name] = entry
        record_result(artifacts, "AT-21", result)
    finally:
        restore_mp4(api, target["id"], original_asset)
