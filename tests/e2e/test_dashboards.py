"""Browser E2E over the four dashboards of the running system (real processes, TLS, FFmpeg, crypto).

Flow (PRD AT-01..03, UI-01..04): NVR and Camera enrollment approved in /security, MP4 upload and send in
/camera, AES-GCM verified playback in /nvr, Manager enrollment + access approval + connect in /manager
(two Managers on two origins), TESLA-verified playback, grant revocation, lab topology change.
Steps that are already done (re-run against the same system) are skipped by checking the live state.
"""

from __future__ import annotations

import re
import time

import pytest
from playwright.sync_api import BrowserContext, Page, expect

from conftest import Gateway, wait_for

LONG = 45_000
VIDEO_TIMEOUT = 40_000
BASELINE_CAMERAS, BASELINE_MANAGERS = 3, 2


def open_page(browser, base: str, path: str) -> tuple[BrowserContext, Page]:
    context = browser.new_context(base_url=base, viewport={"width": 1500, "height": 1000})
    page = context.new_page()
    page.goto(path)
    return context, page


def login(scope, username: str, password: str) -> None:
    """Logs in unless this dashboard section already has a session."""
    form = scope.locator("form.login")
    bar = scope.locator(".session-bar")
    expect(form.or_(bar).first).to_be_visible(timeout=LONG)
    if bar.is_visible():
        return
    form.get_by_label("사용자").fill(username)
    form.get_by_label("비밀번호").fill(password)
    form.get_by_role("button", name="로그인").click()
    expect(scope.locator(".session-bar")).to_be_visible(timeout=LONG)


def field(scope, label: str):
    page = scope if isinstance(scope, Page) else scope.page
    return scope.locator(".field", has=page.locator(".field-label", has_text=re.compile(f"^{label}$")))


def approve(security: Page, principal_id: str, access: bool = False) -> None:
    """Approves the pending registration (or access request) row for `principal_id` in /security."""
    row = security.locator(".review", has_text=principal_id)
    if access:
        row = row.filter(has_text="대상 NVR")
    expect(row).to_be_visible(timeout=LONG)
    row.get_by_role("button", name="승인").click()
    dialog = security.get_by_role("dialog")
    dialog.get_by_label("사유").fill("E2E 승인")
    dialog.get_by_role("button", name="승인").click()
    expect(dialog).to_be_hidden(timeout=LONG)
    expect(row).to_have_count(0, timeout=LONG)


def request_enrollment_if_needed(scope) -> bool:
    button = scope.get_by_role("button", name="등록 요청")
    try:
        button.wait_for(state="visible", timeout=4000)
    except Exception:
        return False
    button.click()
    return True


def ensure_viewing(system, security: Page, page: Page, manager: dict, channels: int) -> None:
    """Manager enrollment, access request + approval and NVR connection, until every tile plays."""
    viewer = page.locator("section.viewer")
    login(viewer, manager["viewerUsername"], system.password(manager["viewerUsername"]))
    if request_enrollment_if_needed(viewer):
        approve(security, manager["id"])
    expect(field(viewer, "등록 상태").get_by_text("ACTIVE")).to_be_visible(timeout=LONG)
    page.wait_for_timeout(1500)
    request_access = viewer.get_by_role("button", name="시청 권한 요청")
    if request_access.is_visible():
        request_access.click()
        expect(field(viewer, "권한 상태")).to_contain_text("승인 대기", timeout=LONG)
        approve(security, manager["id"], access=True)
    expect(field(viewer, "권한 상태").get_by_text("승인됨")).to_be_visible(timeout=LONG)
    connect = viewer.get_by_role("button", name="NVR 연결")
    if connect.is_visible():
        connect.click()
    expect(field(viewer, "연결 상태").get_by_text("READY")).to_be_visible(timeout=LONG)
    expect(field(viewer, "체크포인트 동기화")).to_contain_text("구간", timeout=LONG)
    viewer.get_by_role("button", name="9분할").click()
    expect(viewer.locator('.tile[data-feed-state="playing"]')).to_have_count(channels, timeout=VIDEO_TIMEOUT)


@pytest.fixture(scope="module")
def topology(system):
    """At least the acceptance baseline of 3 Cameras and 2 Managers (the v1.1 default is 2/2)."""
    api = Gateway(system)
    try:
        api.login("lab", "lab")
        snapshot = api.get("/v1/lab/topology")
        cameras = max(BASELINE_CAMERAS, len(snapshot["cameras"]))
        managers = max(BASELINE_MANAGERS, len(snapshot["managers"]))
        if (cameras, managers) != (len(snapshot["cameras"]), len(snapshot["managers"])):
            response = api.send("PUT", "/v1/lab/topology", "lab",
                                {"cameraCount": cameras, "managerCount": managers, "removeIds": [],
                                 "revision": snapshot["revision"], "dryRun": False})
            assert response.status_code == 202, response.text
            job_id = response.json()["jobId"]
            job = wait_for(lambda: (lambda j: j if j["status"] != "RUNNING" else None)(
                api.get(f"/v1/lab/jobs/{job_id}")), 180, message=f"topology job {job_id}")
            assert job["status"] == "SUCCEEDED", job
            snapshot = api.get("/v1/lab/topology")
    finally:
        api.close()
    assert len(snapshot["cameras"]) >= BASELINE_CAMERAS and len(snapshot["managers"]) >= BASELINE_MANAGERS, snapshot
    return snapshot


@pytest.fixture(scope="module")
def pages(browser, system):
    opened = {}
    for name, base, path in (("security", system.base, "/security"), ("nvr", system.base, "/nvr"),
                             ("camera", system.base, "/camera"), ("manager1", system.base, "/manager"),
                             ("manager2", system.alt_base, "/manager")):
        opened[name] = open_page(browser, base, path)
    yield {name: page for name, (_, page) in opened.items()}
    for context, _ in opened.values():
        context.close()


def test_enroll_stream_and_view_everything(system, topology, pages, artifacts):
    security, nvr, camera = pages["security"], pages["nvr"], pages["camera"]
    login(security, "secadmin", system.password("secadmin"))

    # NVR Server: enrollment request -> Security approval -> ACTIVE and listening (UI-02, UI-04).
    login(nvr, "nvrop", system.password("nvrop"))
    if request_enrollment_if_needed(nvr):
        approve(security, system.config.nvr_id)
    expect(field(nvr, "등록 상태").get_by_text("ACTIVE")).to_be_visible(timeout=LONG)
    expect(field(nvr, "Camera 수신").get_by_text("수신 중")).to_be_visible(timeout=LONG)

    # Cameras: enrollment, approval with NVR assignment, MP4 upload, input, send (UI-01).
    login(camera, "camop", system.password("camop"))
    cameras = sorted(topology["cameras"], key=lambda c: c["index"])
    for entry in cameras:
        camera.goto(f"/camera?id={entry['id']}")
        expect(camera.locator(".panel-head h3", has_text=f"Camera {entry['index']:02d} 등록")).to_be_visible(timeout=LONG)
        if request_enrollment_if_needed(camera):
            approve(security, entry["id"])
        expect(field(camera, "등록 상태").get_by_text("ACTIVE")).to_be_visible(timeout=LONG)

        camera.wait_for_timeout(1500)
        if not camera.get_by_text("송신 중 (NVR ACK 수신)").is_visible():
            sample = system.paths.var / "samples" / f"camera-{(entry['index'] - 1) % 3 + 1}.mp4"
            camera.locator("input[type=file]").set_input_files(str(sample))
            expect(camera.get_by_text("업로드와 MP4 검사를 마쳤습니다")).to_be_visible(timeout=LONG)
            expect(field(camera, "해상도·코덱")).to_contain_text("1280×720 · h264")
            camera.get_by_role("button", name="입력 적용").click()
            expect(camera.get_by_text("MP4 입력을 적용했습니다.")).to_be_visible(timeout=LONG)
            expect(camera.locator("video.preview")).to_be_visible()
            camera.get_by_role("button", name="송신 시작").click()
        expect(camera.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
        expect(field(camera, "수집 키 ID").locator("code")).not_to_have_text("-")
    camera.screenshot(path=str(artifacts / "camera.png"), full_page=True)

    # NVR: every channel plays AES-GCM verified video through MSE.
    nvr.get_by_role("button", name="9분할").click()
    playing = nvr.locator('.tile[data-feed-state="playing"]')
    expect(playing).to_have_count(len(cameras), timeout=VIDEO_TIMEOUT)
    nvr.wait_for_timeout(2500)
    nvr.screenshot(path=str(artifacts / "nvr.png"), full_page=True)

    # Two Managers on two origins: enrollment, access request, approval, connect, TESLA playback (UI-03).
    managers = sorted(topology["managers"], key=lambda m: m["index"])[:2]
    for key, entry in zip(("manager1", "manager2"), managers):
        page = pages[key]
        ensure_viewing(system, security, page, entry, len(cameras))
        rows = page.locator("section.viewer .ws-bottom tbody tr")
        expect(rows).to_have_count(len(cameras), timeout=LONG)
        for index in range(len(cameras)):
            expect(rows.nth(index).locator(".badge.good")).to_have_count(3, timeout=LONG)
        page.wait_for_timeout(2500)
        page.screenshot(path=str(artifacts / f"{key}.png"), full_page=True)

    expect(security.locator("table", has_text="권한 버전").get_by_text("ACTIVE")).to_have_count(2, timeout=LONG)
    security.screenshot(path=str(artifacts / "security.png"), full_page=True)


def test_display_latency_is_measured_and_reported(system, gateway: Gateway):
    """Browser display latency samples reach the NVR status (requestVideoFrameCallback path)."""
    gateway.login("nvr", "nvrop")
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        channels = gateway.get("/v1/nvr/status")["channels"]
        measured = [c for c in channels if c["displayLatencyMs"] and c["displayLatencyMs"]["count"] > 0]
        if measured:
            assert all(0 <= c["displayLatencyMs"]["p50"] < 5000 for c in measured), measured
            return
        time.sleep(1)
    pytest.fail("no display latency samples reported by the NVR dashboard")


def test_revocation_blocks_only_the_revoked_manager(system, topology, pages, artifacts):
    """AT-06 on the dashboards: Manager 2 loses video at once, Manager 1 keeps playing, completion is shown."""
    security = pages["security"]
    login(security, "secadmin", system.password("secadmin"))
    channels = len(topology["cameras"])
    keeper, target = sorted(topology["managers"], key=lambda m: m["index"])[:2]
    ensure_viewing(system, security, pages["manager1"], keeper, channels)
    ensure_viewing(system, security, pages["manager2"], target, channels)
    manager1 = pages["manager1"].locator("section.viewer")
    manager2 = pages["manager2"].locator("section.viewer")

    grants = security.locator("table", has_text="권한 버전").locator("tbody tr", has_text=target["id"][:8])
    active = grants.filter(has=security.get_by_role("button", name="회수"))
    expect(active).to_have_count(1, timeout=LONG)
    active.get_by_role("button", name="회수").click()
    dialog = security.get_by_role("dialog")
    dialog.get_by_label("사유").fill("E2E 회수")
    dialog.get_by_role("button", name="회수").click()
    expect(active).to_have_count(0, timeout=LONG)
    expect(grants.filter(has_text="REVOKED").first).to_be_visible(timeout=LONG)

    expect(field(manager2, "권한 상태").get_by_text("회수됨")).to_be_visible(timeout=LONG)
    expect(manager2.locator(".tile:not(.is-blocked)")).to_have_count(0, timeout=LONG)
    expect(manager2.locator('.tile[data-feed-state="playing"]')).to_have_count(0, timeout=LONG)

    tiles = manager1.locator('.tile[data-feed-state="playing"]')
    expect(tiles.first).to_be_visible(timeout=LONG)
    before = int(tiles.first.locator(".tile-foot span").nth(1).inner_text().split()[-1])
    pages["manager1"].wait_for_timeout(3000)
    after = int(tiles.first.locator(".tile-foot span").nth(1).inner_text().split()[-1])
    assert after > before, (before, after)
    pages["manager2"].screenshot(path=str(artifacts / "manager2-revoked.png"), full_page=True)

    ensure_viewing(system, security, pages["manager2"], target, channels)


def test_lab_topology_add_and_remove_manager(system, topology, pages, artifacts):
    page = pages["manager1"]
    page.bring_to_front()
    lab = page.locator("section.lab")
    login(lab, "lab", system.password("lab"))
    counts = lab.get_by_label("Manager 수")
    current = len(topology["managers"])

    counts.fill(str(current + 1))
    lab.get_by_role("button", name="변경 미리보기").click()
    expect(lab.locator(".plan")).to_contain_text(f"Manager {current} → {current + 1}", timeout=LONG)
    expect(lab.locator(".plan li", has_text="새 계정 생성")).to_have_count(1)
    lab.get_by_role("button", name="적용").click()
    credentials = lab.locator(".credentials li")
    expect(credentials).to_have_count(1, timeout=60_000)
    username = credentials.first.locator("code").first.inner_text()
    assert re.fullmatch(r"viewer-[0-9a-f]{8}", username), username
    page.screenshot(path=str(artifacts / "lab-added.png"), full_page=True)

    new_entry = lab.locator(".instances li", has_text=username)
    expect(new_entry).to_be_visible(timeout=LONG)
    new_id = new_entry.locator("code").first.inner_text()
    counts.fill(str(current))
    lab.get_by_role("checkbox", name=f"{new_id} 제거").check()
    lab.get_by_role("button", name="변경 미리보기").click()
    expect(lab.locator(".plan li.error", has_text=new_id)).to_be_visible(timeout=LONG)
    lab.get_by_role("button", name="적용").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text(new_id)
    dialog.get_by_role("button", name="제거 포함 적용").click()
    expect(lab.locator(".instances li", has_text=new_id)).to_have_count(0, timeout=60_000)
    jobs = lab.locator("table tbody tr")
    expect(jobs.first.locator(".badge").first).to_have_text("SUCCEEDED", timeout=60_000)
