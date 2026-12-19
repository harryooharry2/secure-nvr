"""FR-02 YouTube tab capture, agent half: WebM over the capture socket -> FFmpeg stdin -> P2 -> NVR -> Manager.

The browser half (getDisplayMedia, Capture Handle, MediaRecorder) needs a user permission prompt and is
covered by the manual test in TEST_REPORT.md. Here a VP8 WebM in live mode (unknown-size clusters, the
container MediaRecorder emits) is pushed in ~100 ms chunks, exactly as the gateway relays browser blobs.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import aiohttp
import pytest

import camera_agent.agent as camera_module
from nvr_env import CAMOP, start_stack
from nvrproto import ids
from nvrproto.errors import ApiError
from security_env import wait_for

pytestmark = pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg is required")

VIDEO_ID = "dQw4w9WgXcQ"


def make_webm(path: Path, seconds: float) -> bytes:
    subprocess.run([shutil.which("ffmpeg"), "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
                    "-i", "testsrc2=size=1280x720:rate=30", "-t", str(seconds), "-c:v", "libvpx",
                    "-deadline", "realtime", "-cpu-used", "8", "-b:v", "2M", "-f", "webm", "-live", "1",
                    str(path)], check=True)
    return path.read_bytes()


async def send_paced(ws: aiohttp.ClientWebSocketResponse, data: bytes, seconds: float) -> None:
    """Sends the file over `seconds` in 100 ms chunks (the MediaRecorder timeslice)."""
    chunks = max(1, int(seconds * 10))
    size = -(-len(data) // chunks)
    for offset in range(0, len(data), size):
        await ws.send_bytes(data[offset:offset + size])
        await asyncio.sleep(0.1)


async def start_youtube(camera, revision: int = 3) -> None:
    status, reply = await camera.call("POST", "/start", {"sourceRevision": revision, "type": "YOUTUBE",
                                                         "videoId": VIDEO_ID})
    assert status == 202, reply
    await wait_for(lambda: camera.agent.job is not None and camera.agent.job.connection == "CONNECTED", 15)


async def test_tab_capture_reaches_manager_verified(tmp_path):
    webm = make_webm(tmp_path / "capture.webm", 6.0)
    stack = await start_stack(tmp_path / "root")
    try:
        camera = await stack.add_camera()
        manager = await stack.add_manager()
        await start_youtube(camera)
        ws = await camera.ui.websocket("/capture", CAMOP)
        sender = asyncio.create_task(send_paced(ws, webm, 6.0))

        await wait_for(lambda: stack.nvr.channels.get(camera.id) is not None
                       and stack.nvr.channels.get(camera.id).init is not None, 15)
        await wait_for(lambda: camera.id in manager.agent.relay.channels, 10)
        frames = await manager.live_frames(camera.id, 8, timeout_s=15)
        kinds = [header["kind"] for header, _ in frames]
        assert kinds[0] == "init" and kinds.count("media") >= 5, kinds
        assert frames[0][0]["codec"].lower().startswith("avc1.4d"), frames[0][0]
        status = await camera.status()
        assert status["inputType"] == "YOUTUBE" and status["sendState"] == "STREAMING", status
        assert status["captureBytes"] > 0
        assert stack.nvr.channels.get(camera.id).input_type == "YOUTUBE"

        await sender
        await ws.close()
        await wait_for(lambda: camera.agent.job.send_state == "ENDED", 15)
        final = await camera.status()
        assert final["error"].startswith("SHARE_ENDED"), final
        assert final["acked"] >= 10, final
    finally:
        await stack.close()


async def control_message(ws: aiohttp.ClientWebSocketResponse) -> dict:
    """Next text message from the agent (binary/other frames are not expected on this socket)."""
    message = await asyncio.wait_for(ws.receive(), 5)
    assert message.type == aiohttp.WSMsgType.TEXT, message
    return json.loads(message.data)


async def test_youtube_pause_resume_opens_new_stream(tmp_path):
    """v1.1: player pause stops sending at once; resume = new recorder -> new P2 stream (new K_up, seq 0)."""
    first_webm = make_webm(tmp_path / "first.webm", 4.0)
    second_webm = make_webm(tmp_path / "second.webm", 4.0)
    stack = await start_stack(tmp_path / "root")
    try:
        camera = await stack.add_camera()
        manager = await stack.add_manager()
        await start_youtube(camera)
        ws = await camera.ui.websocket("/capture", CAMOP)
        sender = asyncio.create_task(send_paced(ws, first_webm, 4.0))
        await wait_for(lambda: camera.agent.stream_state() == "PLAYING", 15)
        await wait_for(lambda: camera.id in manager.agent.relay.channels, 10)
        await manager.live_frames(camera.id, 4, timeout_s=15)
        first = await camera.status()
        first_stream = stack.nvr.channels.get(camera.id).stream_id

        # Camera dashboard: the YouTube player paused -> {"type": "pause"}
        await ws.send_str(json.dumps({"type": "pause"}))
        await wait_for(lambda: camera.agent.stream_state() == "PAUSED", 2)
        await sender
        received = stack.nvr.channels.get(camera.id).received
        await ws.send_bytes(second_webm[:4096])  # recorder data arriving while paused is dropped
        await asyncio.sleep(1.5)
        assert stack.nvr.channels.get(camera.id).received == received, "nothing is sent while paused"
        paused = await camera.status()
        assert paused["state"] == "PAUSED" and paused["transmission"] == "ENABLED" and paused["fps"] == 0.0, paused

        # NVR dashboard Resume: the agent asks the dashboard to play its player
        status, reply = await camera.call("POST", "/playback", {"action": "play"})
        assert status == 200, reply
        assert await control_message(ws) == {"type": "control", "action": "play"}

        # the player plays again: a new MediaRecorder (complete WebM) -> new encoder and new P2 stream
        await ws.send_str(json.dumps({"type": "resume"}))
        sender = asyncio.create_task(send_paced(ws, second_webm, 4.0))
        await wait_for(lambda: camera.agent.stream_state() == "PLAYING", 10)
        await wait_for(lambda: stack.nvr.channels.get(camera.id).stream_id not in (None, first_stream), 10)
        frames = await manager.live_frames(camera.id, 4, timeout_s=15)
        assert all(header["streamId"] != ids.to_str(first_stream) for header, _ in frames if header["kind"] == "media")
        resumed = await camera.status()
        assert resumed["keyId"] and resumed["keyId"] != first["keyId"], "a new K_up for the new stream"
        channel = stack.nvr.channels.get(camera.id)
        assert channel.tag_failures == 0 and channel.rejects == 0

        # NVR dashboard Pause on a tab capture: stops sending now and asks the dashboard to pause the player
        status, reply = await camera.call("POST", "/playback", {"action": "pause"})
        assert status == 200 and reply["state"] == "PAUSED", reply
        assert await control_message(ws) == {"type": "control", "action": "pause"}
        sender.cancel()
        await asyncio.gather(sender, return_exceptions=True)
        await ws.close()
    finally:
        await stack.close()


async def test_capture_socket_rules(tmp_path):
    stack = await start_stack(tmp_path / "root")
    try:
        camera = await stack.add_camera()
        with pytest.raises(ApiError) as excinfo:
            await camera.ui.websocket("/capture", CAMOP)
        assert excinfo.value.__cause__.status == 409

        status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "YOUTUBE",
                                                             "videoId": "not-an-id"})
        assert status == 422 and reply["code"] == "INVALID_INPUT", reply

        await start_youtube(camera)
        first = await camera.ui.websocket("/capture", CAMOP)
        with pytest.raises(ApiError) as excinfo:
            await camera.ui.websocket("/capture", CAMOP)
        assert excinfo.value.__cause__.status == 409

        status, reply = await camera.call("POST", "/stop", {"sourceRevision": 3})
        assert status == 200 and reply["sendState"] == "STOPPED", reply
        message = await asyncio.wait_for(first.receive(), 5)
        assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED), message
        await first.close()
    finally:
        await stack.close()


async def test_capture_stall_ends_the_share(tmp_path, monkeypatch):
    monkeypatch.setattr(camera_module, "CAPTURE_STALL_S", 1.0)
    stack = await start_stack(tmp_path / "root")
    try:
        camera = await stack.add_camera()
        await start_youtube(camera)
        ws = await camera.ui.websocket("/capture", CAMOP)
        await wait_for(lambda: camera.agent.job.send_state == "ENDED", 10)
        status = await camera.status()
        assert status["error"] == "SHARE_ENDED (capture stalled)", status
        message = await asyncio.wait_for(ws.receive(), 5)
        assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED), message
        await ws.close()
    finally:
        await stack.close()
