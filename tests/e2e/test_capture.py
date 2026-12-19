"""YouTube tab capture acceptance on the running system: AT-04, AT-20 (share picker cases), AT-23.

Chrome's share picker is browser UI that Playwright cannot click, so these tests are not part of `make e2e`
(TEST_REPORT.md, "YouTube 화면 공유 시험"). YouTube stops playback in a browser driven by automation after about
44 s of video (player error 5, reproduced without any capture), so the two tests are split by how long they play:

- `make e2e-capture`: AT-04 and AT-20 in a Chrome driven by Playwright, which reads the dashboard messages.
  Playback starts right before the AT-04 share, and everything that needs a playing tab finishes within ~30 s.
  - Manual picker (default; the PRD's real test). Whenever the console prints "[operator]", do what it says in
    Chrome's share picker: cancel it, pick the decoy tab, or pick the "YouTube 재생 탭" tab. Each prompt waits
    CAPTURE_PROMPT_S seconds (default 120).
  - CAPTURE_AUTO_SELECT=1. Chrome's --auto-select-tab-capture-source-by-title picks the tab by its title. Same
    getDisplayMedia, Capture Handle, MediaRecorder, P2 and P4 path, but no person chooses the tab, so it does not
    replace the manual run (PRD 7). The deny case needs a person and is not run in this mode.
- `make e2e-at23`: AT-23 (10 minutes) in a plain Chrome that the operator uses: no automation, a temporary profile
  that trusts only the UI certificate's public key. The test applies the YouTube input, waits until the operator
  shares and sends the player tab, then measures with headless viewers and the API. It always needs a person.

Both run in a regular Chrome profile: Chrome hides the Capture Handle between tabs of an off-the-record profile
(every Playwright browser.new_context() is one), and the camera page would refuse the right tab as WRONG_TAB.

Needs internet access to youtube.com and a video the operator may capture and retransmit: CAPTURE_YOUTUBE_URL,
default Sintel (Blender Foundation, CC BY 3.0, 14:48). The video must outlast the run: a paused, ended or failed
video gives Chrome no new frames, and the Camera agent ends a share that sends nothing for 10 s (CAPTURE_STALL_S).
Needs three streaming cameras and two approved Managers
(run `make e2e` first). Camera 3 is switched to YouTube for the run and back to its MP4 afterwards. AT-23 measures
CAPTURE_SOAK_SECONDS (default 600) after SOAK_WARMUP_SECONDS (default 60). Results: test-results/e2e/capture.json,
test-results/soak/at23-<timestamp>.{json,md} and screenshots in test-results/e2e/.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, expect

from conftest import ACTIVE_SEND, Gateway, LiveRecorder, ensure_streaming, ensure_viewer_ready, wait_for
from test_acceptance import apply_youtube, camera, now_ms, restore_mp4, stop
from test_dashboards import LONG, VIDEO_TIMEOUT, login
from test_soak import WARMUP_S, failures_of, measure, open_screens, write_report

pytestmark = pytest.mark.capture

AUTO_SELECT = os.environ.get("CAPTURE_AUTO_SELECT") == "1"
MODE = "auto-select" if AUTO_SELECT else "manual"
HEADLESS = AUTO_SELECT and os.environ.get("CAPTURE_HEADLESS") == "1"
YOUTUBE_URL = os.environ.get("CAPTURE_YOUTUBE_URL", "https://www.youtube.com/watch?v=eRsGyueVLvQ")
PROMPT_MS = float(os.environ.get("CAPTURE_PROMPT_S", "120")) * 1000
OPERATOR_WAIT_S = float(os.environ.get("CAPTURE_OPERATOR_WAIT_S", "300"))
CAPTURE_SOAK_SECONDS = int(os.environ.get("CAPTURE_SOAK_SECONDS", "600"))
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
# Auto-select matches a tab title; only the tab that should be shared carries it at the time of the request.
PICK_TITLE = "securenvr-share-this-tab"
DECOY_TITLE = "잘못된 탭 - 선택하면 거부되어야 함"
SHARE_END_DRAIN_MS = 3000  # fragments already encoded when the share ends may still arrive

START_WITH = """async ([cameraId, revision, captureId]) => {
  const session = await (await fetch('/v1/auth/session?slot=camera')).json();
  const response = await fetch(`/v1/cameras/${cameraId}/start`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-CSRF-Token': session.csrfToken,
              'Idempotency-Key': crypto.randomUUID()},
    body: JSON.stringify({sourceRevision: revision, captureId}),
  });
  return [response.status, (await response.json()).code ?? null];
}"""
CONNECT_WITH = """([cameraId, captureId]) => new Promise((resolve) => {
  const socket = new WebSocket(`wss://${location.host}/v1/ui/cameras/${cameraId}/capture`);
  socket.onopen = () => socket.send(JSON.stringify({captureId}));
  socket.onclose = (event) => resolve(event.code);
  setTimeout(() => resolve('open'), 10000);
})"""


def operator(message: str, wait_s: float = PROMPT_MS / 1000, always: bool = False) -> None:
    if always or not AUTO_SELECT:
        print(f"\n[operator] {message} ({wait_s:.0f}초 안에)", flush=True)


def set_title(page: Page, title: str) -> None:
    page.evaluate("title => { document.title = title; }", title)


def record(artifacts, name: str, value: dict, mode: str = MODE) -> None:
    path = artifacts / "capture.json"
    results = json.loads(path.read_text()) if path.exists() else {}
    results[name] = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "mode": mode, "url": YOUTUBE_URL, **value}
    path.write_text(json.dumps(results, indent=2, ensure_ascii=False))


def nvr_channel(api: Gateway, camera_id: str) -> dict:
    return {c["cameraId"]: c for c in api.get("/v1/nvr/status")["channels"]}[camera_id]


def sending_youtube(agent: dict) -> bool:
    return agent.get("sendState") == "STREAMING" and agent.get("inputType") == "YOUTUBE"


def start_playback(player: Page) -> None:
    """A click in the middle of the embedded player starts it; YouTube's own button markup changes too often."""
    status = player.locator(".player-page p")
    try:
        player.locator(".player-frame iframe").click(timeout=20_000)
        expect(status).to_have_text("재생 중", timeout=15_000)
    except (PlaywrightError, AssertionError):
        operator("재생 탭에서 YouTube 영상의 재생 버튼을 누르세요")
        expect(status).to_have_text("재생 중", timeout=PROMPT_MS)


@pytest.fixture
def setup(system):
    """Gateway client, the two approved viewers and the camera that is switched to YouTube (camera 3)."""
    cameras = sorted(ensure_streaming(system), key=lambda c: c["index"])
    if len(cameras) < 3:
        pytest.skip("needs three enrolled cameras (run `make e2e` first)")
    api = Gateway(system)
    for slot, username in (("camera", "camop"), ("nvr", "nvrop"), ("lab", "lab")):
        api.login(slot, username)
    viewers = [m["viewerUsername"] for m in sorted(api.get("/v1/lab/topology")["managers"],
                                                   key=lambda m: m["index"])[:2]]
    for username in viewers:
        ensure_viewer_ready(system, username)
    target = cameras[2]
    yield api, viewers, target
    restore_mp4(api, target["id"], target["source"]["assetId"])
    api.close()


@pytest.fixture
def capture_context(browser, system, tmp_path):
    """Camera and player tabs in a second Chrome with a regular profile: visible unless CAPTURE_HEADLESS=1."""
    args = [f"--ignore-certificate-errors-spki-list={system.ui_spki}", "--autoplay-policy=no-user-gesture-required",
            "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
            "--disable-background-timer-throttling"]
    if AUTO_SELECT:
        args.append(f"--auto-select-tab-capture-source-by-title={PICK_TITLE}")
    context = browser.browser_type.launch_persistent_context(
        str(tmp_path / "chrome-profile"), channel="chrome", headless=HEADLESS, args=args, base_url=system.base,
        viewport={"width": 1400, "height": 900})
    yield context
    context.close()


@pytest.fixture
def operator_chrome(system, tmp_path):
    """Opens URLs in a plain Chrome process (no automation flags) with a temporary profile pinning the UI key."""
    if not CHROME.exists():
        pytest.skip(f"Google Chrome is not installed at {CHROME}")
    processes: list[subprocess.Popen] = []

    def launch(url: str) -> None:
        processes.append(subprocess.Popen(
            [str(CHROME), f"--user-data-dir={tmp_path / 'operator-chrome'}",
             f"--ignore-certificate-errors-spki-list={system.ui_spki}", "--no-first-run", "--no-default-browser-check",
             url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    yield launch
    for process in processes:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()


def test_at04_at20_tab_capture(system, browser, setup, capture_context, artifacts):
    api, viewers, target = setup
    target_id = target["id"]
    context = capture_context
    recorder = LiveRecorder(system)
    nvr_feed = recorder.add("nvr", "nvrop", target_id, "nvr")
    manager_feeds = [recorder.add(username, username, target_id, "manager") for username in viewers]
    opened: dict[str, Page] = {}
    try:
        page = opened["camera"] = context.pages[0] if context.pages else context.new_page()
        page.goto(f"/camera?id={target_id}")
        login(page, "camop", system.password("camop"))
        expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=LONG)
        with recorder:
            apply_youtube(page, confirm=True, url=YOUTUBE_URL)
            expect(page.get_by_text("YouTube 입력을 적용했습니다.")).to_be_visible(timeout=LONG)
            stopped_at = now_ms()
            time.sleep(1.5)
            baseline = nvr_channel(api, target_id)["received"]

            with context.expect_page() as popup, page.expect_response(
                    lambda r: r.url.endswith("/capture-sessions")) as issued:
                page.get_by_role("button", name="재생 탭 열기").click()
            player = opened["player"] = popup.value
            capture_id = issued.value.json()["captureId"]
            revision = camera(api, target_id)["source"]["revision"]
            expect(player.locator(".player-page p")).to_have_text("준비됨 — 재생을 시작하세요", timeout=LONG)

            # AT-20: denied share
            if AUTO_SELECT:
                record(artifacts, "AT-20-deny", {"result": "미실행", "reason": "needs a person to cancel the picker"})
            else:
                page.bring_to_front()
                operator("공유 선택 창이 열리면 '취소'를 누르세요 (AT-20 권한 거부)")
                page.get_by_role("button", name="탭 공유 시작").click()
                expect(page.get_by_text("SHARE_DENIED")).to_be_visible(timeout=PROMPT_MS)
                record(artifacts, "AT-20-deny", {"result": "통과", "shown": "SHARE_DENIED"})

            # AT-20: wrong tab (a tab without this camera's Capture Handle)
            decoy = context.new_page()
            decoy.set_content(f"<title>{DECOY_TITLE}</title><h1>{DECOY_TITLE}</h1>")
            if AUTO_SELECT:
                set_title(decoy, PICK_TITLE)
                set_title(player, "YouTube 재생 탭")
            page.bring_to_front()
            operator(f"공유 선택 창에서 '{DECOY_TITLE}' 탭을 선택하고 '공유'를 누르세요 (AT-20 잘못된 탭)")
            page.get_by_role("button", name="탭 공유 시작").click()
            expect(page.get_by_text("WRONG_TAB")).to_be_visible(timeout=PROMPT_MS)
            decoy.close()
            record(artifacts, "AT-20-wrong-tab", {"result": "통과", "shown": "WRONG_TAB"})

            # AT-04: the player tab, playing, previewed, then sent
            start_playback(player)
            playback_started = now_ms()
            if AUTO_SELECT:
                set_title(player, PICK_TITLE)
            page.bring_to_front()
            operator("공유 선택 창에서 'YouTube 재생 탭' 탭을 선택하고 '공유'를 누르세요 (AT-04)")
            page.get_by_role("button", name="탭 공유 시작").click()
            page.wait_for_function("""() => {
              const v = document.querySelector('video.preview:not(.hidden)');
              return !!v && v.videoWidth > 0 && v.currentTime > 0.5;
            }""", timeout=PROMPT_MS)
            page.screenshot(path=str(artifacts / "at04-camera-preview.png"), full_page=True)
            time.sleep(2)
            agent = camera(api, target_id)["agent"]
            assert agent.get("sendState") not in ACTIVE_SEND, agent
            assert nvr_channel(api, target_id)["received"] == baseline, "NVR received video before 'send'"
            for feed in [nvr_feed, *manager_feeds]:
                early = [f for f in feed.frames if f["receivedMs"] > stopped_at + 1500]
                assert not early, f"{feed.name}: {len(early)} frames before 'send'"

            send_clicked = now_ms()
            page.get_by_role("button", name="확인 후 송신 시작").click()
            expect(page.get_by_text("송신 중 (NVR ACK 수신)")).to_be_visible(timeout=60_000)
            for feed in [nvr_feed, *manager_feeds]:
                wait_for(lambda: len(feed.media(send_clicked)) >= 10, 30, message=f"{feed.name} YouTube fragments")
            assert nvr_channel(api, target_id)["inputType"] == "YOUTUBE"
            nvr_digests = {(f["streamId"], f["seq"]): f["digest"] for f in nvr_feed.media(send_clicked)}
            matched = {}
            for feed in [nvr_feed, *manager_feeds]:
                after = [f for f in feed.frames if f["receivedMs"] >= send_clicked]
                assert after[0]["kind"] == "init", f"{feed.name}: the YouTube stream must start with its init"
                if feed is nvr_feed:
                    continue
                same = 0
                for frame in feed.media(send_clicked):
                    expected = nvr_digests.get((frame["streamId"], frame["seq"]))
                    if expected is not None:
                        assert frame["digest"] == expected, f"{feed.name}: content differs from the NVR"
                        same += 1
                assert same > 0, f"{feed.name}: no fragment in common with the NVR"
                matched[feed.name] = same

            manager_context = browser.new_context(base_url=system.base, viewport={"width": 1400, "height": 900})
            try:
                manager_page = manager_context.new_page()
                manager_page.goto("/manager")
                viewer = manager_page.locator("section.viewer")
                login(viewer, viewers[0], system.password(viewers[0]))
                viewer.get_by_role("button", name="9분할").click()
                tile = viewer.locator(f'.tile[data-camera="{target_id}"]')
                expect(tile).to_have_attribute("data-feed-state", "playing", timeout=VIDEO_TIMEOUT)
                time.sleep(3)
                tile.screenshot(path=str(artifacts / "at04-manager-tile.png"))
                player.screenshot(path=str(artifacts / "at04-player-tab.png"))
            finally:
                manager_context.close()
            record(artifacts, "AT-04", {"result": "통과", "nvrFramesBeforeSend": 0,
                                        "managerDigestsMatchingNvr": matched,
                                        "playbackSecondsAtEnd": round((now_ms() - playback_started) / 1000, 1),
                                        "screenshots": ["at04-player-tab.png", "at04-camera-preview.png",
                                                        "at04-manager-tile.png"]})

            # AT-20: share ended by closing the shared tab; no restart before a new approval
            ended_at = now_ms()
            player.close()
            expect(page.get_by_text("SHARE_ENDED")).to_be_visible(timeout=LONG)
            wait_for(lambda: camera(api, target_id)["agent"].get("sendState") not in ACTIVE_SEND, 30,
                     message="camera to stop after the share ended")
            time.sleep(5)
            late = nvr_feed.media(ended_at + SHARE_END_DRAIN_MS)
            assert not late, f"{len(late)} fragments more than {SHARE_END_DRAIN_MS} ms after the share ended"
            expect(page.get_by_role("button", name="탭 공유 시작")).to_be_disabled()
            expect(page.get_by_role("button", name="확인 후 송신 시작")).to_be_disabled()
            reuse_start = page.evaluate(START_WITH, [target_id, revision, capture_id])
            reuse_socket = page.evaluate(CONNECT_WITH, [target_id, capture_id])
            assert reuse_start == [403, "CAPTURE_REJECTED"], reuse_start
            assert reuse_socket == 4403, reuse_socket
            assert camera(api, target_id)["agent"].get("sendState") not in ACTIVE_SEND
            record(artifacts, "AT-20-share-end", {"result": "통과", "shown": "SHARE_ENDED",
                                                  "fragmentsAfterDrain": 0, "reuseStart": reuse_start,
                                                  "reuseSocketClose": reuse_socket})
    except BaseException:
        for name, tab in opened.items():
            if not tab.is_closed():
                tab.screenshot(path=str(artifacts / f"capture-failure-{name}.png"))
        raise


def test_at23_youtube_in_operator_chrome(system, browser, setup, operator_chrome, artifacts):
    if AUTO_SELECT:
        pytest.skip("AT-23 needs a person sharing the tab in a Chrome that is not driven by automation")
    api, viewers, target = setup
    target_id = target["id"]
    stop(api, target_id)
    revision = camera(api, target_id)["source"]["revision"]
    response = api.send("PUT", f"/v1/cameras/{target_id}/source", "camera",
                        {"revision": revision, "type": "YOUTUBE", "youtubeUrl": YOUTUBE_URL})
    assert response.status_code == 200, response.text

    operator_chrome(f"{system.base}/camera?id={target_id}")
    operator(f"열린 Chrome 창에서 camop으로 로그인하고 (비밀번호는 {system.paths.secrets_dir / 'credentials.txt'}), "
             f"Camera {target['index']:02d}의 '재생 탭 열기' → 재생 탭에서 영상 재생 → '탭 공유 시작'에서 "
             "'YouTube 재생 탭' 선택 → 미리보기 확인 → '확인 후 송신 시작'을 누르세요. "
             f"측정은 {WARMUP_S + CAPTURE_SOAK_SECONDS}초 동안 이어지며 그동안 재생 탭을 닫거나 일시 정지하지 "
             "마세요 (화면이 10초 넘게 바뀌지 않으면 Camera가 공유를 끝냅니다)",
             wait_s=OPERATOR_WAIT_S, always=True)
    wait_for(lambda: sending_youtube(camera(api, target_id)["agent"]), OPERATOR_WAIT_S, interval=2,
             message="the operator to send the YouTube tab")

    contexts, screens = open_screens(browser, system, viewers)
    before = camera(api, target_id)["agent"]
    try:
        streaming = sorted((c for c in api.get("/v1/cameras") if c["agent"].get("sendState") == "STREAMING"),
                           key=lambda c: c["index"])
        report = measure(system, browser, streaming, viewers, screens, CAPTURE_SOAK_SECONDS, WARMUP_S,
                         title="AT-23 MP4 2 + YouTube 1")
    finally:
        for screen_context in contexts:
            screen_context.close()
    after = camera(api, target_id)["agent"]
    same_job = after.get("jobId") == before.get("jobId")
    capture_bytes = (after.get("captureBytes") or 0) - (before.get("captureBytes") or 0) if same_job else None
    report["capture"] = {
        "mode": "operator Chrome (manual share)", "url": YOUTUBE_URL, "camera": target["index"],
        "captureBrowser": f"Google Chrome {browser.version} (operator, not automated, temporary profile)",
        "sameJobThroughout": same_job,
        "stillSendingYoutube": sending_youtube(after),
        "captureBytesDuringRun": capture_bytes,
        "agent": {k: after.get(k) for k in ("fps", "bitrateBps", "captureBytes", "sent", "acked", "error")},
        "encodeToVerifiedMs": report["sockets"][f"nvr/{target['index']}"]["captureToVerifiedMs"],
        "tabDisplayToCapture": "미측정: 재생 탭 표시 시점과 캡처 시점은 화면 타임코드 대조가 필요",
    }
    failures = failures_of(report)
    if not (same_job and sending_youtube(after)):
        failures.append("the YouTube share did not last the whole run")
    path = write_report(report, "at23")
    record(artifacts, "AT-23", {"result": "실패" if failures else "통과", "report": path.name, "failures": failures},
           mode="operator")
    assert not failures, failures
