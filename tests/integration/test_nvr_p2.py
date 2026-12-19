"""Phase 3: camera -> NVR over P2 with the real Security Server, NVR, camera agent and FFmpeg.

Covers FR-01/02/02A/03 and the NVR part of AT-03/AT-04: only fragments that pass AES-256-GCM
verification under the per-stream K_up (with S, C, streamID, u, seq bound as AAD) reach the
NVR channel; tampered, misaddressed, unassigned or revoked inputs never do.
"""

from __future__ import annotations

import asyncio
import shutil
import uuid

import aiohttp
import pytest

from nvrproto import PROTOCOL_VERSION, ids
from nvrproto.aead import NONCE_PREFIX_UP, SealingKey
from nvrproto.cbor import dec, enc
from nvrproto.envelope import KIND_INIT, KIND_MEDIA, UpHeader, control, seal_up
from nvrproto.fmp4 import iter_boxes
from nvrproto.secret import SecretBytes
from camera_agent.agent import CameraAgent
from camera_agent.uplink import IngestLink
from nvr_env import CAMOP, NVROP, Camera, encode_segments, make_video, start_stack
from security_env import wait_for
from supervisor.backends import UnixBackend

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="FFmpeg is required")]


@pytest.fixture(scope="session")
def video(tmp_path_factory):
    return make_video(tmp_path_factory.mktemp("media") / "clip.mp4", seconds=3)


@pytest.fixture(scope="session")
def short_video(tmp_path_factory):
    return make_video(tmp_path_factory.mktemp("media") / "short.mp4", seconds=1.2, rate=25, size="640x360")


@pytest.fixture(scope="session")
def segments(video):
    return encode_segments(video, 4)


@pytest.fixture
async def stack(tmp_path):
    stack = await start_stack(tmp_path)
    yield stack
    await stack.close()


def channel(stack, camera_id: str) -> dict:
    """The NVR dashboard entry for a camera (the same object the NVR status API returns)."""
    stack.nvr.channels.get(camera_id)
    return next(c for c in stack.nvr.status()["channels"] if c["cameraId"] == camera_id)


def box_types(data: bytes) -> list[str]:
    return [kind for kind, _, _ in iter_boxes(data)]


async def open_raw_link(stack, camera) -> IngestLink:
    identity = camera.agent.enrollment.identity()
    client = camera.agent.enrollment.mtls_client("nvr", stack.sec.config.nvr_id, identity)
    link = IngestLink(client, stack.sec.config.nvr_mtls_url(), stack.sec.config.nvr_id, camera.id, camera.agent.clock)
    await link.connect()
    await link.open_stream()
    return link


# ---------------------------------------------------------------------------------------------- happy path
async def test_camera_streams_verified_fragments_to_nvr(stack, video):
    camera = await stack.add_camera()
    path = stack.install_video(video)
    status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path,
                                                         "loop": False})
    assert status == 202 and reply["sendState"] == "STARTING", reply
    frames = await stack.live_frames(camera.id, 6)
    header, init = frames[0]
    assert header["kind"] == "init" and header["codec"].lower().startswith("avc1.4d"), header
    assert box_types(init)[:2] == ["ftyp", "moov"]
    media = frames[1:]
    assert [h["seq"] for h, _ in media] == list(range(1, 6))
    for h, data in media:
        assert h["kind"] == "media" and h["streamId"] == header["streamId"]
        assert box_types(data)[:2] == ["moof", "mdat"]
        assert h["durationUs"] == 200_000
        assert h["verifiedMs"] >= h["captureMs"] - 50
    agent_state = await camera.status()
    assert agent_state["sendState"] == "STREAMING" and agent_state["connection"] == "CONNECTED"
    assert agent_state["registration"]["status"] == "ACTIVE"
    await wait_for(lambda: camera.agent.job.send_state == "ENDED", 10)
    final = await camera.status()
    assert final["sent"] == final["acked"] == 1 + 15, final
    nvr_channel = channel(stack, camera.id)
    assert nvr_channel["received"] == 16 and nvr_channel["tagFailures"] == 0 and nvr_channel["rejects"] == 0
    assert nvr_channel["assigned"] and nvr_channel["inputType"] == "MP4"


async def test_live_rate_matches_prd_format(stack, video):
    camera = await stack.add_camera()
    path = stack.install_video(video)
    await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path, "loop": True})
    await wait_for(lambda: camera.agent.job and camera.agent.job.send_state == "STREAMING", 10)
    await asyncio.sleep(2.5)
    state = await camera.status()
    assert 12.0 <= state["fps"] <= 17.0, state
    assert 0 < state["bitrateBps"] < 3_000_000, state
    nvr_channel = channel(stack, camera.id)
    assert nvr_channel["connected"] and nvr_channel["online"] and 12.0 <= nvr_channel["fps"] <= 17.0, nvr_channel
    status, reply = await camera.call("POST", "/stop", {"sourceRevision": 1})
    assert status == 200 and reply["sendState"] == "STOPPED"
    await wait_for(lambda: not channel(stack, camera.id)["connected"], 5)


async def test_every_loop_pass_gets_new_stream_and_key(stack, short_video):
    camera = await stack.add_camera()
    path = stack.install_video(short_video, "short.mp4")
    seen: list[tuple[str, str]] = []

    def watch():
        c = channel(stack, camera.id)
        if c["streamId"] and (not seen or seen[-1][0] != c["streamId"]):
            seen.append((c["streamId"], c["keyId"]))
        return len(seen) >= 3

    await camera.call("POST", "/start", {"sourceRevision": 7, "type": "MP4", "path": path, "loop": True})
    await wait_for(watch, 15, interval_s=0.02)
    streams = [s for s, _ in seen]
    keys = [k for _, k in seen]
    assert len(set(streams)) == len(streams) and len(set(keys)) == len(keys)
    assert camera.agent.job.loops >= 2
    assert channel(stack, camera.id)["tagFailures"] == 0
    await camera.call("POST", "/stop", {"sourceRevision": 7})


async def test_operator_reconnect_issues_new_stream(stack, video):
    camera = await stack.add_camera()
    path = stack.install_video(video)
    await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path, "loop": True})
    await wait_for(lambda: camera.agent.job and camera.agent.job.send_state == "STREAMING", 10)
    before = channel(stack, camera.id)["streamId"]
    status, reply = await stack.nvr_call("POST", f"/channels/{camera.id}/reconnect")
    assert status == 200 and reply["reconnecting"]
    await wait_for(lambda: channel(stack, camera.id)["streamId"] not in (None, before)
                   and channel(stack, camera.id)["received"] > 0 and camera.agent.job.send_state == "STREAMING", 10)
    await camera.call("POST", "/stop", {"sourceRevision": 1})


# ---------------------------------------------------------------------------------------------- rejection
async def test_tampered_fragments_never_reach_the_channel(stack, segments):
    camera = await stack.add_camera()
    link = await open_raw_link(stack, camera)
    try:
        nvr_channel = stack.nvr.channels.get(camera.id)
        init = segments[0]
        assert init.kind == KIND_INIT
        await link.send_segment(init, camera.agent.clock.wall_ms())
        assert await link.wait_ack(0, 3)
        received = nvr_channel.received
        key = link._key
        now = camera.agent.clock.wall_ms()

        def sealed(seq, segment, **overrides):
            fields = dict(S=link.S, C=link.C, stream_id=link.stream_id, u=link.u, seq=seq, kind=segment.kind,
                          capture_ms=now, pts_us=segment.pts_us, duration_us=segment.duration_us)
            return UpHeader(**fields), seal_up(key, UpHeader(**{**fields, **overrides}), segment.data)

        media = segments[1]
        # 1) ciphertext bit flip
        _, message = sealed(1, media)
        outer = dec(message)
        outer[1] = bytes([outer[1][0] ^ 0x01]) + outer[1][1:]
        await link.ws.send_bytes(enc(outer))
        # 2) header (AAD) changed after sealing: capture time rewritten
        _, message = sealed(2, media)
        outer = dec(message)
        outer[0][9] += 1000
        await link.ws.send_bytes(enc(outer))
        # 3) fragment addressed to another NVR (S) / camera (C)
        _, message = sealed(3, media, S=uuid.uuid4().bytes)
        await link.ws.send_bytes(message)
        _, message = sealed(4, media, C=uuid.uuid4().bytes)
        await link.ws.send_bytes(message)
        # 4) sealed with a key the NVR never issued
        rogue = SealingKey(SecretBytes(b"\x11" * 32), NONCE_PREFIX_UP, 0)
        fields = UpHeader(link.S, link.C, link.stream_id, link.u, 5, KIND_MEDIA, now, media.pts_us,
                          media.duration_us)
        await link.ws.send_bytes(seal_up(rogue, fields, media.data))
        # 5) truncated GCM tag
        _, message = sealed(6, media)
        outer = dec(message)
        outer[1] = outer[1][:-1]
        await link.ws.send_bytes(enc(outer))
        await wait_for(lambda: nvr_channel.tag_failures + nvr_channel.rejects >= 6, 5)
        assert nvr_channel.received == received
        assert nvr_channel.tag_failures >= 3
        # A correctly sealed fragment after the rejections is still accepted (no state corruption).
        link.seq = 7
        seq = await link.send_segment(media, camera.agent.clock.wall_ms())
        assert await link.wait_ack(seq, 3)
        assert nvr_channel.received == received + 1
    finally:
        await link.close()
        await link.client.close()


async def test_replayed_and_reordered_fragments_rejected(stack, segments):
    camera = await stack.add_camera()
    link = await open_raw_link(stack, camera)
    try:
        nvr_channel = stack.nvr.channels.get(camera.id)
        now = camera.agent.clock.wall_ms()
        await link.send_segment(segments[0], now)
        header = UpHeader(link.S, link.C, link.stream_id, link.u, 1, KIND_MEDIA, now, segments[1].pts_us,
                          segments[1].duration_us)
        message = seal_up(link._key, header, segments[1].data)
        await link.ws.send_bytes(message)
        assert await link.wait_ack(1, 3)
        received = nvr_channel.received
        await link.ws.send_bytes(message)
        await wait_for(lambda: nvr_channel.rejects >= 1, 3)
        assert nvr_channel.received == received
    finally:
        await link.close()
        await link.client.close()


async def test_media_without_stream_open_rejected(stack, segments):
    camera = await stack.add_camera()
    identity = camera.agent.enrollment.identity()
    client = camera.agent.enrollment.mtls_client("nvr", stack.sec.config.nvr_id, identity)
    try:
        ws = await client.ws_connect(stack.sec.config.nvr_mtls_url() + "/v1/ingest")
        header = UpHeader(ids.to_bytes(stack.sec.config.nvr_id), ids.to_bytes(camera.id), uuid.uuid4().bytes,
                          uuid.uuid4().bytes, 0, KIND_INIT, 0, 0, 0)
        key = SealingKey(SecretBytes(b"\x22" * 32), NONCE_PREFIX_UP, 0)
        await ws.send_bytes(seal_up(key, header, segments[0].data))
        nvr_channel = stack.nvr.channels.get(camera.id)
        await wait_for(lambda: nvr_channel.rejects >= 1, 3)
        assert nvr_channel.received == 0
        await ws.close()
    finally:
        await client.close()


async def test_unassigned_camera_is_refused_until_assigned(stack, video):
    camera = await stack.add_camera()
    # Fault injection: Security holds no assignment for this (validly certified) camera.
    stack.sec.server.db.execute("DELETE FROM assignments WHERE camera_id = ?", (camera.id,))
    assert await stack.nvr.sync_now()
    assert camera.id not in stack.nvr.authz.snapshot.cameras
    path = stack.install_video(video)
    status, _ = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path, "loop": True})
    assert status == 202
    await wait_for(lambda: camera.agent.job.error == "NOT_AUTHORIZED", 10)
    assert stack.nvr.channels.get(camera.id).received == 0
    status, reply = await stack.sec.ui_call("POST", "/v1/security/assignments",
                                            {"cameraId": camera.id, "nvrId": stack.sec.config.nvr_id})
    assert status == 200, reply
    camera.agent.job._wake.set()
    await wait_for(lambda: camera.agent.job.send_state == "STREAMING", 15)
    assert stack.nvr.channels.get(camera.id).received > 0
    await camera.call("POST", "/stop", {"sourceRevision": 1})


async def test_revoked_camera_is_disconnected_and_refused(stack, video):
    camera = await stack.add_camera()
    path = stack.install_video(video)
    await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path, "loop": True})
    await wait_for(lambda: camera.agent.job and camera.agent.job.send_state == "STREAMING", 10)
    serial = camera.agent.enrollment.state()["serial"]
    status, reply = await stack.sec.ui_call("POST", f"/v1/security/certificates/{serial}/revoke",
                                            {"reason": "test revocation"})
    assert status == 200, reply
    await wait_for(lambda: not stack.nvr.channels.get(camera.id).connected, 10)
    received = stack.nvr.channels.get(camera.id).received
    await wait_for(lambda: camera.agent.job.error == "NOT_AUTHORIZED", 10)
    await asyncio.sleep(1.5)
    assert stack.nvr.channels.get(camera.id).received == received
    await camera.call("POST", "/stop", {"sourceRevision": 1})


async def test_ingest_refuses_other_roles(stack):
    manager_id = str(uuid.uuid4())
    manager = await stack.sec.enroll("manager", manager_id)
    client = manager.mtls_client("nvr", stack.sec.config.nvr_id)
    try:
        with pytest.raises(aiohttp.WSServerHandshakeError) as info:
            await client.ws_connect(stack.sec.config.nvr_mtls_url() + "/v1/ingest")
        assert info.value.status == 403
    finally:
        await client.close()


# ---------------------------------------------------------------------------------------------- agent API
async def test_camera_api_validates_input_and_roles(stack, video):
    camera = await stack.add_camera()
    stack.install_video(video)
    (stack.paths.root / "outside.mp4").write_bytes(b"not inside assets")
    for path in ("../outside.mp4", "/etc/hosts", "missing.mp4", "", "test.mp4\x00.txt"):
        status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path})
        assert status == 422 and reply["code"] == "INVALID_PATH", (path, reply)
    status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "RTSP", "path": "x"})
    assert status == 422
    status, _ = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": "test.mp4"},
                                  headers=NVROP)
    assert status == 403
    status, _ = await camera.call("GET", "/status", headers={})
    assert status == 403
    status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": "test.mp4",
                                                         "loop": True})
    assert status == 202, reply
    status, reply = await camera.call("POST", "/start", {"sourceRevision": 2, "type": "MP4", "path": "test.mp4"})
    assert status == 409 and reply["code"] == "STREAMING"
    status, reply = await camera.call("POST", "/stop", {"sourceRevision": 9})
    assert status == 409
    status, reply = await camera.call("POST", "/stop", {"sourceRevision": 1}, headers=CAMOP)
    assert status == 200 and reply["sendState"] == "STOPPED"


async def test_unenrolled_camera_cannot_start(stack, video):
    agent = CameraAgent(stack.paths, stack.sec.config, stack.sec.keystore, str(uuid.uuid4()))
    await agent.start()
    camera = Camera(agent, UnixBackend("camera", agent.socket_path))
    stack.cameras.append(camera)
    stack.install_video(video)
    status, reply = await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": "test.mp4"})
    assert status == 409 and reply["code"] == "NOT_ENROLLED"


async def test_source_error_reported(stack):
    camera = await stack.add_camera()
    (stack.paths.assets_dir / "broken.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64)
    await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": "broken.mp4"})
    await wait_for(lambda: camera.agent.job.send_state == "SOURCE_ERROR", 10)
    state = await camera.status()
    assert state["error"] and state["sent"] == 0


async def test_camera_decommission_revokes_and_forgets_keys(stack, video):
    camera = await stack.add_camera()
    path = stack.install_video(video)
    await camera.call("POST", "/start", {"sourceRevision": 1, "type": "MP4", "path": path, "loop": True})
    await wait_for(lambda: camera.agent.job and camera.agent.job.send_state == "STREAMING", 10)
    status, reply = await camera.call("POST", "/decommission")
    assert status == 200 and reply["status"] == "DECOMMISSIONED", reply
    assert camera.agent.enrollment.identity() is None
    assert stack.sec.keystore.get(camera.agent.enrollment.key_name) is None
    await wait_for(lambda: camera.id not in stack.nvr.authz.snapshot.cameras, 10)
    await wait_for(lambda: not stack.nvr.channels.get(camera.id).connected, 5)


async def test_nvr_status_and_live_require_operator_role(stack):
    status, reply = await stack.nvr_call("GET", "/status")
    assert status == 200 and reply["listening"] and reply["lease"]["valid"], reply
    assert reply["registration"]["status"] == "ACTIVE"
    status, _ = await stack.nvr_call("GET", "/status", headers=CAMOP)
    assert status == 403
    with pytest.raises(Exception):
        ws = await stack.nvr_ui.websocket(f"/live/{uuid.uuid4()}", CAMOP)
        await ws.close()
