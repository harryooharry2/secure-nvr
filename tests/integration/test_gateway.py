"""UI gateway: slot sessions, RBAC, CSRF/Origin/Idempotency, lab topology, camera inputs, headers."""

import shutil
import subprocess
import uuid

import pytest
from aiohttp import web

from nvrproto.config import camera_socket_name
from supervisor.topology import viewer_username
from supervisor_env import ORIGIN, build_env

pytestmark = pytest.mark.integration


@pytest.fixture
async def env(tmp_path):
    environment = build_env(tmp_path)
    yield environment
    await environment.gateway.topology.wait_idle()
    environment.close()


@pytest.fixture
async def client(env):
    c = env.client()
    yield c
    await c.close()


async def bootstrap(env):
    job = env.gateway.topology.ensure_initialized()
    env.gateway.topology.start_job(job)
    await env.gateway.topology.wait_idle()
    return job


# ---------------------------------------------------------------- sessions and roles
async def test_login_sets_host_prefixed_strict_cookie(client):
    response = await client.login("lab", "lab")
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("__Host-nvr-lab=")
    for attribute in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"):
        assert attribute.lower() in cookie.lower()
    assert "domain" not in cookie.lower()
    session = (await client.http.get("/v1/auth/session", params={"slot": "lab"})).json()
    assert session["authenticated"] and session["roles"] == ["lab_operator"]


async def test_login_failures(client):
    assert (await client.login("lab", "lab", "wrong")).status_code == 401
    assert (await client.login("lab", "nvrop")).status_code == 403  # role does not match the slot
    assert (await client.login("root", "lab")).status_code == 422
    for _ in range(4):
        await client.login("camera", "camop", "wrong")
    assert (await client.login("camera", "camop", "wrong")).status_code == 401
    assert (await client.login("camera", "camop")).status_code == 429  # locked even with the right password


async def test_login_requires_allowed_origin(client):
    for origin in ("https://evil.example", "http://127.0.0.1:8443"):
        response = await client.http.post("/v1/auth/login", headers={"Origin": origin},
                                          json={"slot": "lab", "username": "lab", "password": "lab-pw"})
        assert response.status_code == 403


async def test_each_api_area_requires_its_own_slot(client):
    await client.login("nvr", "nvrop")
    for path in ("/v1/lab/topology", "/v1/cameras", "/v1/security/overview", "/v1/viewer/status"):
        assert (await client.http.get(path)).status_code == 401, path
    put = await client.send("PUT", "/v1/lab/topology", "lab", {"cameraCount": 1, "managerCount": 1,
                                                               "revision": 0, "dryRun": True})
    assert put.status_code == 401


async def test_mutations_need_csrf_origin_and_idempotency_key(env, client):
    await bootstrap(env)
    await client.login("lab", "lab")
    body = {"cameraCount": 4, "managerCount": 2, "revision": 1, "dryRun": True}
    assert (await client.send("PUT", "/v1/lab/topology", "lab", body, csrf=None)).status_code == 403
    assert (await client.send("PUT", "/v1/lab/topology", "lab", body, csrf="forged")).status_code == 403
    bad_origin = await client.send("PUT", "/v1/lab/topology", "lab", body, headers={"Origin": "https://evil"})
    assert bad_origin.status_code == 403
    no_key = await client.http.put("/v1/lab/topology", json=body, headers={"X-CSRF-Token": client.csrf["lab"]})
    assert no_key.status_code == 422 and no_key.json()["code"] == "IDEMPOTENCY_KEY_REQUIRED"
    assert (await client.send("PUT", "/v1/lab/topology", "lab", body)).status_code == 200


async def test_logout_invalidates_session(client):
    await client.login("security", "secadmin")
    response = await client.send("POST", "/v1/auth/logout", "security", {"slot": "security"})
    assert response.status_code == 204
    assert (await client.http.get("/v1/auth/session", params={"slot": "security"})).json() == {
        "authenticated": False}


# ---------------------------------------------------------------- lab topology (R-01 / AT-01 logic)
async def test_bootstrap_creates_default_topology_with_viewer_accounts(env, client):
    job = await bootstrap(env)
    await client.login("lab", "lab")
    topology = (await client.http.get("/v1/lab/topology")).json()
    assert topology["revision"] == 1
    assert [c["index"] for c in topology["cameras"]] == [1, 2, 3]
    assert [m["index"] for m in topology["managers"]] == [1, 2]
    first = (await client.http.get(f"/v1/lab/jobs/{job}")).json()
    assert first["status"] == "SUCCEEDED" and len(first["credentials"]) == 2
    assert (await client.http.get(f"/v1/lab/jobs/{job}")).json()["credentials"] == []  # shown once
    credentials_file = (env.paths.secrets_dir / "credentials.txt").read_text()
    for entry in first["credentials"]:
        assert entry["username"] == viewer_username(entry["managerId"]) and entry["password"] in credentials_file


async def test_topology_up_down_preserves_ids_and_rejects_bad_requests(env, client):
    await bootstrap(env)
    await client.login("lab", "lab")
    before = (await client.http.get("/v1/lab/topology")).json()
    keep_cameras = {c["id"] for c in before["cameras"]}

    plan = (await client.send("PUT", "/v1/lab/topology", "lab", {
        "cameraCount": 5, "managerCount": 3, "revision": 1, "dryRun": True})).json()["plan"]
    assert len(plan["addCameras"]) == 2 and len(plan["addManagers"]) == 1
    assert [c["index"] for c in plan["addCameras"]] == [4, 5]

    key = str(uuid.uuid4())
    body = {"cameraCount": 5, "managerCount": 3, "revision": 1, "dryRun": False}
    applied = await client.send("PUT", "/v1/lab/topology", "lab", body, key=key)
    assert applied.status_code == 202
    replay = await client.send("PUT", "/v1/lab/topology", "lab", body, key=key)
    assert replay.status_code == 202 and replay.json() == applied.json()
    conflict = await client.send("PUT", "/v1/lab/topology", "lab", {**body, "cameraCount": 4}, key=key)
    assert conflict.status_code == 409
    await env.gateway.topology.wait_idle()
    stale = await client.send("PUT", "/v1/lab/topology", "lab", body)
    assert stale.status_code == 409 and stale.json()["code"] == "REVISION_CONFLICT"

    grown = (await client.http.get("/v1/lab/topology")).json()
    assert len(grown["cameras"]) == 5 and len(grown["managers"]) == 3
    assert keep_cameras <= {c["id"] for c in grown["cameras"]}
    assert [plan_entry["id"] for plan_entry in plan["addCameras"]] == [c["id"] for c in grown["cameras"][3:]]
    new_manager = grown["managers"][2]["id"]
    assert env.gateway.accounts.viewer_for_manager(new_manager) is not None

    revision = grown["revision"]
    remove_cameras = [c["id"] for c in grown["cameras"][3:]]
    for bad, code in (({"cameraCount": 3, "managerCount": 2, "removeIds": remove_cameras}, "REMOVE_COUNT_MISMATCH"),
                      ({"cameraCount": 9, "managerCount": 3, "removeIds": []}, "OUT_OF_RANGE"),
                      ({"cameraCount": 0, "managerCount": 3, "removeIds": []}, "OUT_OF_RANGE"),
                      ({"cameraCount": 4, "managerCount": 3, "removeIds": [str(uuid.uuid4())]}, "UNKNOWN_ID")):
        response = await client.send("PUT", "/v1/lab/topology", "lab", {**bad, "revision": revision})
        assert response.status_code == 422 and response.json()["code"] == code, bad

    viewer = env.client()
    username = viewer_username(new_manager)
    password = env.gateway.topology.job(applied.json()["jobId"], reveal_credentials=True)["credentials"][0]["password"]
    assert (await viewer.login("viewer", username, password)).status_code == 200

    shrink = await client.send("PUT", "/v1/lab/topology", "lab", {
        "cameraCount": 3, "managerCount": 2, "removeIds": remove_cameras + [new_manager], "revision": revision})
    assert shrink.status_code == 202
    await env.gateway.topology.wait_idle()
    after = (await client.http.get("/v1/lab/topology")).json()
    assert {c["id"] for c in after["cameras"]} == keep_cameras
    assert {m["id"] for m in after["managers"]} == {m["id"] for m in before["managers"]}
    assert set(env.control.decommissioned) == {("camera", cid) for cid in remove_cameras} | {("manager", new_manager)}
    assert (await viewer.http.get("/v1/auth/session", params={"slot": "viewer"})).json()["authenticated"] is False
    assert (await viewer.login("viewer", username, password)).status_code == 401
    await viewer.close()


async def test_partial_failure_and_retry(env, client):
    await bootstrap(env)
    await client.login("lab", "lab")
    plan = (await client.send("PUT", "/v1/lab/topology", "lab", {
        "cameraCount": 5, "managerCount": 2, "revision": 1, "dryRun": True})).json()["plan"]
    failing = plan["addCameras"][1]["id"]
    env.control.fail_start.add(failing)
    job_id = (await client.send("PUT", "/v1/lab/topology", "lab", {
        "cameraCount": 5, "managerCount": 2, "revision": 1})).json()["jobId"]
    await env.gateway.topology.wait_idle()
    job = (await client.http.get(f"/v1/lab/jobs/{job_id}")).json()
    assert job["status"] == "PARTIAL"
    assert {i["targetId"]: i["status"] for i in job["items"]}[failing] == "FAILED"

    env.control.fail_start.clear()
    retry = await client.send("POST", f"/v1/lab/jobs/{job_id}/retry", "lab", {})
    assert retry.status_code == 202
    await env.gateway.topology.wait_idle()
    retried = (await client.http.get(f"/v1/lab/jobs/{retry.json()['jobId']}")).json()
    assert retried["status"] == "SUCCEEDED" and [i["targetId"] for i in retried["items"]] == [failing]
    statuses = {c["id"]: c["status"] for c in (await client.http.get("/v1/lab/topology")).json()["cameras"]}
    assert statuses[failing] == "RUNNING"
    assert sum(1 for kind, cid in env.control.started if cid == failing) == 1


async def test_viewer_cannot_change_topology(env, client):
    await bootstrap(env)
    manager_id = env.gateway.topology.running("manager")[0]["id"]
    env.gateway.accounts.set_password(viewer_username(manager_id), "viewer-pw")
    assert (await client.login("lab", viewer_username(manager_id), "viewer-pw")).status_code == 403
    assert (await client.login("viewer", viewer_username(manager_id), "viewer-pw")).status_code == 200
    response = await client.send("PUT", "/v1/lab/topology", "viewer", {
        "cameraCount": 1, "managerCount": 1, "revision": 1})
    assert response.status_code == 401


async def test_viewer_is_routed_only_to_own_manager(env, client):
    await bootstrap(env)
    managers = [row["id"] for row in env.gateway.topology.running("manager")]
    env.gateway.accounts.set_password(viewer_username(managers[0]), "viewer-pw")
    await client.login("viewer", viewer_username(managers[0]), "viewer-pw")
    response = await client.http.get("/v1/viewer/status")
    assert response.status_code == 503  # own agent is not running in this test
    assert response.json()["message"] == f"manager:{managers[0]} is not running"
    assert env.gateway.backends._cache.keys() >= {f"manager:{managers[0]}"}
    assert f"manager:{managers[1]}" not in env.gateway.backends._cache


# ---------------------------------------------------------------- camera inputs
@pytest.fixture(scope="module")
def sample_mp4(tmp_path_factory):
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg is None:
        pytest.skip("ffmpeg not installed")
    path = tmp_path_factory.mktemp("media") / "sample.mp4"
    subprocess.run([ffmpeg, "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=15:duration=1",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", str(path)], check=True)
    return path.read_bytes()


async def test_camera_source_rules(env, client, sample_mp4):
    await bootstrap(env)
    camera, other = [row["id"] for row in env.gateway.topology.running("camera")][:2]
    await client.login("camera", "camop")

    upload = await client.send("POST", f"/v1/cameras/{camera}/assets", "camera", None,
                               files={"file": ("clip.mp4", sample_mp4, "video/mp4")})
    assert upload.status_code == 201, upload.text
    asset = upload.json()
    assert asset["width"] == 320 and asset["codec"] == "h264"
    broken = await client.send("POST", f"/v1/cameras/{camera}/assets", "camera", None,
                               files={"file": ("broken.mp4", sample_mp4[:2000], "video/mp4")})
    assert broken.status_code == 422 and broken.json()["code"] == "INVALID_MEDIA"
    not_video = await client.send("POST", f"/v1/cameras/{camera}/assets", "camera", None,
                                  files={"file": ("x.mp4", b"\x00" * 4096, "video/mp4")})
    assert not_video.status_code == 422

    preview = await client.http.get(f"/v1/cameras/{camera}/assets/{asset['assetId']}/preview")
    assert preview.status_code == 200 and preview.content == sample_mp4
    assert (await client.http.get(f"/v1/cameras/{other}/assets/{asset['assetId']}/preview")).status_code == 404

    source = f"/v1/cameras/{camera}/source"
    mixed = await client.send("PUT", source, "camera", {"revision": 1, "type": "MP4", "assetId": asset["assetId"],
                                                         "youtubeUrl": "https://youtu.be/dQw4w9WgXcQ"})
    assert mixed.status_code == 422 and mixed.json()["code"] == "MIXED_FIELDS"
    assert (await client.send("PUT", source, "camera", {"revision": 1, "type": "RTSP"})).status_code == 422
    foreign = await client.send("PUT", f"/v1/cameras/{other}/source", "camera",
                                {"revision": 1, "type": "MP4", "assetId": asset["assetId"], "loop": True})
    assert foreign.status_code == 422 and foreign.json()["code"] == "UNKNOWN_ASSET"
    ok = await client.send("PUT", source, "camera", {"revision": 1, "type": "MP4", "assetId": asset["assetId"],
                                                      "loop": True})
    assert ok.status_code == 200 and ok.json()["sourceRevision"] == 2
    stale = await client.send("PUT", source, "camera", {"revision": 1, "type": "YOUTUBE",
                                                         "youtubeUrl": "https://youtu.be/dQw4w9WgXcQ"})
    assert stale.status_code == 409
    bad_url = await client.send("PUT", source, "camera", {"revision": 2, "type": "YOUTUBE",
                                                           "youtubeUrl": "https://evil.example/watch?v=dQw4w9WgXcQ"})
    assert bad_url.status_code == 422 and bad_url.json()["code"] == "INVALID_URL"
    youtube = await client.send("PUT", source, "camera", {"revision": 2, "type": "YOUTUBE",
                                                           "youtubeUrl": "https://www.youtube.com/watch?v=dQw4w9WgXcQ"})
    assert youtube.json()["videoId"] == "dQw4w9WgXcQ" and youtube.json()["sourceRevision"] == 3
    other_camera = (await client.http.get(f"/v1/cameras/{other}")).json()
    assert other_camera["source"]["type"] is None  # settings do not leak between cameras


async def test_capture_sessions_are_bound_to_camera_account_and_session(env, client):
    await bootstrap(env)
    camera, other = [row["id"] for row in env.gateway.topology.running("camera")][:2]
    await client.login("camera", "camop")
    await client.send("PUT", f"/v1/cameras/{camera}/source", "camera",
                      {"revision": 1, "type": "YOUTUBE", "youtubeUrl": "https://youtu.be/dQw4w9WgXcQ"})
    issued = await client.send("POST", f"/v1/cameras/{camera}/capture-sessions", "camera",
                               {"type": "YOUTUBE", "sourceRevision": 2})
    assert issued.status_code == 201
    capture = issued.json()
    assert capture["playerPath"].startswith(f"/player/{camera}?h=")
    player = await client.http.get(f"/v1/player/{capture['captureHandle']}")
    assert player.json() == {"cameraId": camera, "videoId": "dQw4w9WgXcQ"}

    intruder = env.client()
    await intruder.login("camera", "camop2")
    stolen = await intruder.send("POST", f"/v1/cameras/{camera}/start", "camera",
                                 {"sourceRevision": 2, "captureId": capture["captureId"]})
    assert stolen.status_code == 403
    assert (await intruder.http.get(f"/v1/player/{capture['captureHandle']}")).status_code == 404
    await intruder.close()

    wrong_camera = await client.send("POST", f"/v1/cameras/{other}/start", "camera",
                                     {"sourceRevision": 1, "captureId": capture["captureId"]})
    assert wrong_camera.status_code == 409  # other camera has no source configured
    old_revision = await client.send("POST", f"/v1/cameras/{camera}/start", "camera",
                                     {"sourceRevision": 1, "captureId": capture["captureId"]})
    assert old_revision.status_code == 409

    reissued = await client.send("POST", f"/v1/cameras/{camera}/capture-sessions", "camera",
                                 {"type": "YOUTUBE", "sourceRevision": 2})
    replaced = await client.send("POST", f"/v1/cameras/{camera}/start", "camera",
                                 {"sourceRevision": 2, "captureId": capture["captureId"]})
    assert reissued.status_code == 201 and replaced.status_code == 403  # previous session discarded


async def test_capture_id_starts_only_once(env, client):
    """A captureId is single use: refused starts release it, an accepted start consumes it."""
    await bootstrap(env)
    camera = env.gateway.topology.running("camera")[0]["id"]
    accept = {"value": False}
    starts = []

    async def start(request):
        starts.append(await request.json())
        if not accept["value"]:
            return web.json_response({"code": "NOT_ENROLLED", "message": "camera is not enrolled"}, status=409)
        return web.json_response({"jobId": str(uuid.uuid4())}, status=202)

    async def status(_):
        return web.json_response({"sendState": "IDLE"})

    app = web.Application()
    app.add_routes([web.get("/status", status), web.post("/start", start)])
    runner = web.AppRunner(app)
    await runner.setup()
    await web.UnixSite(runner, str(env.paths.socket(camera_socket_name(camera)))).start()
    try:
        await client.login("camera", "camop")
        await client.send("PUT", f"/v1/cameras/{camera}/source", "camera",
                          {"revision": 1, "type": "YOUTUBE", "youtubeUrl": "https://youtu.be/dQw4w9WgXcQ"})
        issued = await client.send("POST", f"/v1/cameras/{camera}/capture-sessions", "camera",
                                   {"type": "YOUTUBE", "sourceRevision": 2})
        body = {"sourceRevision": 2, "captureId": issued.json()["captureId"]}

        refused = await client.send("POST", f"/v1/cameras/{camera}/start", "camera", body)
        assert refused.status_code == 409  # the agent refused, so the capture session is still unused
        accept["value"] = True
        first = await client.send("POST", f"/v1/cameras/{camera}/start", "camera", body)
        assert first.status_code == 202, first.text
        again = await client.send("POST", f"/v1/cameras/{camera}/start", "camera", body)
        assert again.status_code == 403 and again.json()["code"] == "CAPTURE_REJECTED"
        assert len(starts) == 2 and starts[-1]["videoId"] == "dQw4w9WgXcQ"
        assert "captureId" not in starts[-1]  # the agent never sees the browser's capture secret
    finally:
        await runner.cleanup()


# ---------------------------------------------------------------- headers and static routes
async def test_security_headers_and_player_csp(client):
    camera_page = await client.http.get("/camera")
    player_page = await client.http.get("/player/abc")
    api = await client.http.get("/v1/ui/config")
    for response in (camera_page, player_page, api):
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert "strict-transport-security" not in response.headers
    assert "youtube" not in camera_page.headers["content-security-policy"]
    assert "frame-src https://www.youtube.com" in player_page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in player_page.headers["content-security-policy"]
    assert api.json()["origins"] == [ORIGIN, "https://localhost:8443"]
