"""Phase 4: NVR -> Manager over P3/P4/P5 with the real Security Server, NVR, camera and Manager agents.

TESLA (Δ=50 ms, d=2), AES-256-GCM under K_view[g] and BOOT anchor checks run in the production
code over TLS 1.3 / mTLS. Only verifier-delivered fragments reach a Manager's dashboard relay.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import shutil
import time
from dataclasses import replace

import aiohttp
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization

from nvrproto import PROTOCOL_VERSION, ids
from nvrproto.aead import NONCE_PREFIX_VIEW, TAG_BYTES, make_nonce
from nvrproto.cbor import enc
from nvrproto.envelope import KIND_MEDIA, ViewHeader, control, parse, parse_data
from nvrproto.errors import ApiError
from nvrproto.fmp4 import iter_boxes
from nvrproto.tesla import mac_key, media_tag
from nvr_env import NVROP, make_video, start_stack, viewer_headers
from security_env import wait_for

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="FFmpeg is required")]


@pytest.fixture(scope="session")
def video(tmp_path_factory):
    return make_video(tmp_path_factory.mktemp("media") / "clip.mp4", seconds=3)


@pytest.fixture
async def stack(tmp_path):
    stack = await start_stack(tmp_path)
    yield stack
    await stack.close()


@pytest.fixture
async def short_chain_stack(tmp_path):
    """L=300 (15 s per generation) so a normal chain rollover happens inside one test."""
    stack = await start_stack(tmp_path, chain_length=300)
    yield stack
    await stack.close()


@pytest.fixture
def wire(monkeypatch):
    """Every message any Manager link receives: (name, fields, raw, t_rx, link)."""
    from manager_agent.link import ViewLink
    received: list[tuple[str, list, bytes, int, object]] = []
    forward = ViewLink.on_message

    def recording(self, raw: bytes, t_rx: int) -> None:
        name, fields = parse(raw)
        received.append((name, fields, raw, t_rx, self))
        forward(self, raw, t_rx)

    monkeypatch.setattr(ViewLink, "on_message", recording)
    return received


class FiredWatchdog:
    """Reports one clock discontinuity (a real sleep/wake cannot be triggered from a test)."""

    def __init__(self) -> None:
        self.fired = False

    def check(self) -> bool:
        if self.fired:
            return False
        self.fired = True
        return True


async def grant_status(stack, manager) -> str:
    status, grant = await stack.sec.ui_call("GET", f"/v1/grants/{manager.grant_id}")
    assert status == 200, grant
    return grant["status"]


async def wait_grant(stack, manager, expected: str, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while await grant_status(stack, manager) != expected:
        assert time.monotonic() < deadline, f"grant never became {expected}"
        await asyncio.sleep(0.1)


async def streaming_camera(stack, video):
    camera = await stack.add_camera()
    await stack.start_camera(camera, stack.install_video(video))
    return camera


def channel_status(manager_status: dict, camera_id: str) -> dict:
    return next(c for c in manager_status["channels"] if c["cameraId"] == camera_id)


async def delivered_after(manager, camera_id: str, count: int, timeout_s: float = 10.0) -> int:
    relay = manager.agent.relay
    await wait_for(lambda: camera_id in relay.channels, timeout_s)
    start = relay.channels[camera_id].delivered
    await wait_for(lambda: camera_id in relay.channels and relay.channels[camera_id].delivered >= start + count,
                   timeout_s)
    return relay.channels[camera_id].delivered


class Interceptor:
    """An attacker on the path between a Manager's WebSocket reader and its verifier.

    `rewrite(name, fields, raw, t_rx)` returns the messages to deliver instead (or None to pass);
    every message the link received is kept in `seen` as (name, fields, raw, t_rx).
    """

    def __init__(self, link) -> None:
        self.link = link
        self.forward = link.on_message
        self.rewrite = None
        self.seen: list[tuple[str, list, bytes, int]] = []
        link.on_message = self._on_message

    def _on_message(self, raw: bytes, t_rx: int) -> None:
        name, fields = parse(raw)
        self.seen.append((name, fields, raw, t_rx))
        replacement = self.rewrite(name, fields, raw, t_rx) if self.rewrite else None
        for item, at in ([(raw, t_rx)] if replacement is None else replacement):
            self.forward(item, at)

    def inject(self, raw: bytes) -> None:
        self.forward(raw, self.link.clock.monotonic_ns())

    def data(self, kind: int | None = KIND_MEDIA) -> list[tuple[ViewHeader, list, bytes, bytes, bytes]]:
        found = []
        for name, fields, raw, _ in self.seen:
            if name == "DATA":
                header, H, ct, tau = parse_data(fields)
                if kind is None or header.kind == kind:
                    found.append((header, H, ct, tau, raw))
        return found

    def boots(self) -> list[list]:
        return [fields for name, fields, _, _ in self.seen if name == "BOOT"]


class DeliverySpy:
    """Records every fragment the verifier hands to the Manager's dashboard relay."""

    def __init__(self, manager) -> None:
        relay = manager.agent.relay
        self.events = []
        forward = relay.deliver

        def deliver(event) -> None:
            self.events.append(event)
            forward(event)

        relay.deliver = deliver

    def keys(self, since: int = 0) -> list[tuple[bytes, int, int]]:
        return [(e.stream_id, e.seq, e.kind) for e in self.events[since:]]


def first_vcl_nal_type(media: bytes) -> int:
    """NAL type of the first coded slice in a fragment (5 = IDR)."""
    for kind, payload, end in iter_boxes(media):
        if kind == "mdat":
            offset = payload
            while offset + 4 <= end:
                size = int.from_bytes(media[offset:offset + 4], "big")
                nal_type = media[offset + 4] & 0x1F
                if nal_type in (1, 5):
                    return nal_type
                offset += 4 + size
    raise AssertionError("no coded slice in fragment")


def secret_forms(secret: bytes) -> list[str]:
    return [secret.hex(), secret.hex().upper(), base64.b64encode(secret).decode(),
            base64.urlsafe_b64encode(secret).decode().rstrip("=")]


# ---------------------------------------------------------------------------------------------- playback
async def test_manager_plays_only_verified_video_identical_to_nvr(stack, video):
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    nvr_frames, manager_frames = await asyncio.gather(stack.live_frames(camera.id, 10),
                                                      manager.live_frames(camera.id, 8))
    header, init = manager_frames[0]
    assert header["kind"] == "init" and header["codec"].lower().startswith("avc1.4d"), header
    nvr_by_key = {(h["streamId"], h["seq"], h["kind"]): data for h, data in nvr_frames}
    matched = [h for h, data in manager_frames if nvr_by_key.get((h["streamId"], h["seq"], h["kind"])) == data]
    assert len(matched) >= 6, (len(matched), [(h["kind"], h["seq"]) for h, _ in manager_frames])
    media = [h for h, _ in manager_frames[1:]]
    assert all(h["kind"] == "media" for h in media)
    assert [h["seq"] for h in media] == list(range(media[0]["seq"], media[0]["seq"] + len(media)))
    for h in media:
        assert 40 <= h["authMs"] <= 250, h

    status = await manager.status()
    assert status["connection"] == "READY" and status["access"]["status"] == "APPROVED", status
    boot = status["boot"]
    assert boot["keyReceived"] and boot["anchorVerified"] and boot["g"] == stack.hub.publisher.g, boot
    assert boot["e"] == stack.nvr.status()["chain"]["generation"]
    entry = channel_status(status, camera.id)
    assert entry["chain"] in ("OK", "WAIT") and (entry["hmac"], entry["aead"]) == ("OK", "OK"), entry
    assert entry["delivered"] >= 8 and 40 <= entry["authLatencyMs"]["p50"] <= 200, entry
    assert not any(entry["failures"].values()), entry
    nvr = stack.nvr.status()
    assert nvr["managers"]["ready"] == 1 and nvr["publishing"]["paused"] is None, nvr["managers"]
    assert nvr["chain"]["deltaMs"] == 50 and nvr["chain"]["d"] == 2


async def test_view_requires_active_grant(stack, video):
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager(approve=False)
    await asyncio.sleep(1.0)
    status = await manager.status()
    assert status["access"]["status"] == "NONE" and status["connection"] == "DISCONNECTED", status
    for principal in (manager.agent, camera.agent):
        client = principal.enrollment.mtls_client("nvr", stack.sec.config.nvr_id)
        try:
            with pytest.raises(aiohttp.WSServerHandshakeError) as excinfo:
                await client.ws_connect(stack.sec.config.nvr_mtls_url() + "/v1/view")
            assert excinfo.value.status == 403
        finally:
            await client.close()
    assert stack.nvr.status()["managers"]["connected"] == 0


async def test_manager_api_is_per_manager(stack, video):
    manager = await stack.add_manager(approve=False)
    other = viewer_headers("00000000-0000-4000-8000-000000000000")
    status, reply = await manager.call("GET", "/status", headers=other)
    assert status == 403 and reply["code"] == "FORBIDDEN"
    status, reply = await manager.call("GET", "/status", headers={"X-NVR-User": "x", "X-NVR-Roles": "",
                                                                   "X-NVR-Manager-Id": manager.id})
    assert status == 403
    status, reply = await manager.call("GET", "/status", headers=NVROP)
    assert status == 403
    with pytest.raises(ApiError) as excinfo:
        await manager.live_frames("00000000-0000-4000-8000-000000000001", 1)
    assert excinfo.value.__cause__.status == 404


# ---------------------------------------------------------------------------------------------- membership
async def test_mid_join_gets_new_generation_and_disclosed_checkpoint(stack, video):
    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    g_before = stack.hub.publisher.g
    await delivered_after(first, camera.id, 3)
    second = await stack.add_manager()
    g_join = stack.hub.publisher.g
    assert g_join > g_before
    boot = (await second.status())["boot"]
    assert boot["g"] == g_join and boot["anchorVerified"], boot
    assert boot["checkpoint"] > 0, "BOOT checkpoint must be the last disclosed value, not the anchor"
    chain = stack.hub.publisher.chain
    assert boot["checkpoint"] <= chain.last_disclosed
    await wait_for(lambda: first.ready(g_join), 5)
    await asyncio.gather(delivered_after(first, camera.id, 3), delivered_after(second, camera.id, 3))
    assert second.link.verifier.stats["delivered"] > 0
    assert stack.nvr.status()["managers"]["ready"] == 2


async def test_pending_manager_gets_nothing_until_approved(stack, video):
    """AT-05: M2 waits for approval; it gets 0 video bytes and 0 keys, then starts at init + IDR."""
    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    second = await stack.add_manager(approve=False)
    status, reply = await second.call("POST", "/access-request")
    assert status == 201 and reply["status"] == "PENDING", reply
    await asyncio.sleep(1.0)
    state = await second.status()
    assert state["access"]["status"] == "PENDING" and state["connection"] == "DISCONNECTED", state
    assert state["channels"] == [] and second.agent.link is None
    client = second.agent.enrollment.mtls_client("nvr", stack.sec.config.nvr_id)
    try:
        for path in ("/v1/view", "/v1/ingest"):
            with pytest.raises(aiohttp.WSServerHandshakeError) as excinfo:
                await client.ws_connect(stack.sec.config.nvr_mtls_url() + path)
            assert excinfo.value.status == 403, path
    finally:
        await client.close()
    status, _ = await first.call("GET", "/status", headers=viewer_headers(second.id))
    assert status == 403
    with pytest.raises(ApiError) as excinfo:
        await first.ui.websocket(f"/live/{camera.id}", viewer_headers(second.id))
    assert excinfo.value.__cause__.status == 403
    assert set(stack.hub.sessions) == {first.id}

    approved_at = time.monotonic()
    status, decision = await stack.sec.ui_call("POST", f"/v1/access-requests/{reply['requestId']}/decision",
                                               {"decision": "APPROVE", "version": 1})
    assert status == 200, decision
    second.agent.wake()
    await wait_for(lambda: camera.id in second.agent.relay.channels, 10)
    frames = await second.live_frames(camera.id, 2, timeout_s=10)
    first_frame_s = time.monotonic() - approved_at
    assert frames[0][0]["kind"] == "init" and frames[1][0]["kind"] == "media"
    assert first_vcl_nal_type(frames[1][1]) == 5, "playback must start with an IDR frame"
    assert first_frame_s < 3.0, first_frame_s


async def test_old_and_revoked_keys_fail_on_new_data(stack, video):
    """AT-06: a joiner's key cannot open earlier data; a revoked Manager's key cannot open later data."""
    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    spy_first = Interceptor(first.link)
    await delivered_after(first, camera.id, 3)
    before = spy_first.data()
    assert before
    second = await stack.add_manager()
    g_join = stack.hub.publisher.g
    joined_key = second.link.verifier._view_key
    for header, H, ct, _tau, _raw in before:
        assert header.g < g_join
        with pytest.raises(InvalidTag):
            joined_key.open(header.q, ct, enc(H))

    await wait_for(lambda: first.ready(g_join), 5)
    revoked_key = first.link.verifier._view_key
    spy_second = Interceptor(second.link)
    started = time.monotonic()
    await stack.revoke(first)
    await wait_for(lambda: stack.hub.publisher.g > g_join and second.ready(stack.hub.publisher.g), 5)
    rekey_s = time.monotonic() - started
    assert rekey_s < 3.0, rekey_s
    await wait_for(lambda: not first.agent.link_running, 5)
    assert first.agent.link_error == "ACCESS_REVOKED"
    await delivered_after(second, camera.id, 3)
    after = [d for d in spy_second.data() if d[0].g == stack.hub.publisher.g]
    assert after
    for header, H, ct, _tau, _raw in after:
        with pytest.raises(InvalidTag):
            revoked_key.open(header.q, ct, enc(H))
    await wait_grant(stack, first, "REVOKED")
    await first.agent.refresh_access()
    assert first.agent.access["status"] == "REVOKED"
    await asyncio.sleep(1.5)
    assert not first.agent.link_running and set(stack.hub.sessions) == {second.id}


async def test_revocation_completes_when_sync_installs_it_before_the_push(stack, video, monkeypatch):
    """The 5 s lease sync can apply a grant version before its pushed event arrives (answered DUPLICATE).

    The revocation must still rotate K_view, cut the revoked Manager and be reported complete to Security.
    """
    from security_server.outbox import OutboxDispatcher
    forward = OutboxDispatcher.deliver

    async def sync_first(self, event):
        if event["kind"] == "GRANT":
            assert await stack.nvr.sync_now()
        return await forward(self, event)

    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    second = await stack.add_manager()
    await delivered_after(second, camera.id, 2)
    monkeypatch.setattr(OutboxDispatcher, "deliver", sync_first)
    g_before = stack.hub.publisher.g

    await stack.revoke(first)
    await wait_grant(stack, first, "REVOKED")
    assert stack.hub.publisher.g > g_before
    await wait_for(lambda: not first.agent.link_running, 5)
    assert first.agent.link_error == "ACCESS_REVOKED"
    status, overview = await stack.sec.ui_call("GET", "/v1/security/overview")
    assert status == 200
    revoke_event = next(e for e in overview["outbox"] if '"REVOKED"' in e["payload"])
    assert revoke_event["ack_status"] == "DUPLICATE" and revoke_event["applied_at"] is not None
    await wait_for(lambda: second.ready(stack.hub.publisher.g), 5)
    await delivered_after(second, camera.id, 3)


async def test_lost_revocation_report_is_reconfirmed(stack, video, monkeypatch):
    """The NVR rotated but its 'applied' report never reached Security: the acked event is pushed again."""
    from nvr_server.server import NvrServer
    from security_server import outbox
    monkeypatch.setattr(outbox, "RECONFIRM_MS", 500)
    complete = NvrServer._complete_grant_event
    lost: list[str] = []

    async def lose_first_report(self, event):
        if event["payload"]["status"] == "REVOKED" and not lost:
            lost.append(event["eventId"])
            for hook in self.grant_hooks:
                await hook(event)
            return
        await complete(self, event)

    monkeypatch.setattr(NvrServer, "_complete_grant_event", lose_first_report)
    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    await delivered_after(first, camera.id, 2)
    g_before = stack.hub.publisher.g
    await stack.revoke(first)
    await wait_for(lambda: lost and stack.hub.publisher.g > g_before, 5)
    assert await grant_status(stack, first) == "REVOKING"
    await wait_grant(stack, first, "REVOKED", timeout_s=10)
    assert stack.hub.publisher.g == g_before + 1, "re-confirmation must not rotate again"


async def test_aes_key_holder_forgeries_rejected_before_decoder(stack, video):
    """AT-07: new ct + new GCM tag with the old τ fails HMAC; a valid HMAC over a bad GCM tag fails AES-GCM."""
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 2)
    link = manager.link
    spy = Interceptor(link)
    deliveries = DeliverySpy(manager)
    forged: list[tuple[bytes, int, int]] = []

    def forge(name, fields, raw, t_rx):
        if name != "DATA" or len(forged) >= 2:
            return None
        header, H, ct, tau = parse_data(fields)
        if header.kind != KIND_MEDIA:
            return None
        aad = enc(H)
        view_key = link.verifier._view_key
        if not forged:
            plaintext = bytearray(view_key.open(header.q, ct, aad))
            plaintext[-1] ^= 0xFF
            message = enc(["DATA", H, view_key._aes.encrypt(make_nonce(NONCE_PREFIX_VIEW, header.q),
                                                             bytes(plaintext), aad), tau])
        else:
            broken = ct[:-TAG_BYTES] + bytes(b ^ 0x01 for b in ct[-TAG_BYTES:])
            kmac = stack.hub.publisher.chain.mac_key(header.i)
            message = enc(["DATA", H, broken, media_tag(kmac, H, broken)])
        forged.append((header.stream_id, header.seq, header.kind))
        return [(message, t_rx)]

    spy.rewrite = forge
    await wait_for(lambda: len(forged) == 2, 5)
    await asyncio.sleep(0.4)
    stats = link.verifier.stats
    assert stats["hmac_fail"] == 1 and stats["aead_fail"] == 1, stats
    assert not set(deliveries.keys()) & set(forged)
    spy.rewrite = None
    await delivered_after(manager, camera.id, 3)


async def test_disclosure_loss_fake_values_and_long_gap(stack, video):
    """AT-08: two channels, one lost disclosure (recovered), a fake value (no progress), a >32-interval gap (BOOT)."""
    cameras = [await streaming_camera(stack, video) for _ in range(2)]
    manager = await stack.add_manager()
    for camera in cameras:
        await delivered_after(manager, camera.id, 3)
    link = manager.link
    verifier = link.verifier
    spy = Interceptor(link)
    deliveries = DeliverySpy(manager)

    def shared_intervals() -> set:
        cameras_by_interval: dict = {}
        for header, *_ in spy.data(kind=None):
            cameras_by_interval.setdefault((header.e, header.i), set()).add(header.C)
        return {key for key, cams in cameras_by_interval.items() if len(cams) == 2}

    await wait_for(shared_intervals, 10)
    shared = shared_intervals()
    await asyncio.sleep(0.3)
    same_interval = [h for h, *_ in spy.data(kind=None) if (h.e, h.i) in shared]
    assert len({h.C for h in same_interval}) == 2
    delivered = set(deliveries.keys())
    missing = [(ids.short(h.C), h.i, h.seq, h.kind) for h in same_interval
               if (h.stream_id, h.seq, h.kind) not in delivered]
    assert not missing, (missing, dict(verifier.stats))
    assert not any(verifier.stats[k] for k in ("hmac_fail", "aead_fail", "chain_fail", "expired_fail"))

    dropped: list[int] = []

    def drop_one(name, fields, raw, t_rx):
        if name == "DISCLOSE" and not dropped:
            dropped.append(fields[3])
            return []
        return None

    spy.rewrite = drop_one
    await wait_for(lambda: dropped, 2)
    spy.rewrite = None
    await wait_for(lambda: link.current_chain().u > dropped[0], 1)
    await asyncio.sleep(0.3)
    lost_interval = [h for h, *_ in spy.data(kind=None) if h.i == dropped[0]]
    for header in lost_interval:
        assert (header.stream_id, header.seq, header.kind) in set(deliveries.keys())
    assert verifier.stats["expired_fail"] == 0 and verifier.stats["chain_fail"] == 0

    chain = link.current_chain()
    u = chain.u
    chain_fail = verifier.stats["chain_fail"]
    spy.inject(control("DISCLOSE", PROTOCOL_VERSION, link.S, chain.e, u + 1, os.urandom(32)))
    assert verifier.stats["chain_fail"] == chain_fail + 1 and chain.u == u

    boots = link.boots
    blocked_until = time.monotonic() + 1.9
    spy.rewrite = lambda name, *_: [] if name == "DISCLOSE" and time.monotonic() < blocked_until else None
    await wait_for(lambda: link.boots > boots, 6)
    await asyncio.sleep(max(0.0, blocked_until - time.monotonic()))
    spy.rewrite = None
    for camera in cameras:
        await delivered_after(manager, camera.id, 3)


async def test_duplicates_stale_packets_and_restart_never_replay(stack, video, wire):
    """AT-09: duplicates and pre-reconnect packets never replay; a restart never reuses (K_view, nonce)."""
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 2)
    spy = Interceptor(manager.link)
    deliveries = DeliverySpy(manager)
    spy.rewrite = lambda name, fields, raw, t_rx: [(raw, t_rx), (raw, t_rx)] if name == "DATA" else None
    await delivered_after(manager, camera.id, 5)
    spy.rewrite = None
    assert manager.link.verifier.stats["duplicate"] >= 5
    keys = deliveries.keys()
    assert len(keys) == len(set(keys))
    stale_header, *_, stale = spy.data()[-1]

    await manager.agent.disconnect()
    await manager.agent.connect()
    await wait_for(manager.ready, 10)
    link = manager.link
    rejected = link.verifier.stats["header_fail"] + link.verifier.stats["safety_fail"]
    mark = len(deliveries.events)
    link.on_message(stale, link.clock.monotonic_ns())
    assert link.verifier.stats["header_fail"] + link.verifier.stats["safety_fail"] == rejected + 1
    await delivered_after(manager, camera.id, 3)
    assert (stale_header.stream_id, stale_header.seq, stale_header.kind) not in deliveries.keys(mark)

    g_before, e_before = stack.hub.publisher.g, stack.hub.publisher.chain.e
    await stack.restart_nvr()
    assert stack.hub.publisher.g > g_before and stack.hub.publisher.chain.e != e_before
    await wait_for(manager.ready, 15)
    await delivered_after(manager, camera.id, 3, timeout_s=15)

    key_of_g = {}
    for name, fields, *_ in wire:
        if name == "BOOT":
            fingerprint = hashlib.sha256(fields[7]).hexdigest()
            assert key_of_g.setdefault(fields[6], fingerprint) == fingerprint, "one K_view per generation"
    assert g_before in key_of_g and stack.hub.publisher.g in key_of_g
    assert len(set(key_of_g.values())) == len(key_of_g) >= 2
    sealings: dict[tuple[str, int], set[bytes]] = {}
    for name, fields, raw, *_ in wire:
        if name == "DATA":
            header = parse_data(fields)[0]
            sealings.setdefault((key_of_g[header.g], header.q), set()).add(hashlib.sha256(raw).digest())
    reused = {pair: len(envelopes) for pair, envelopes in sealings.items() if len(envelopes) > 1}
    assert sealings and not reused, reused


async def test_security_outage_pauses_publishing_and_never_reactivates_revoked(stack, video):
    """AT-10: Security unreachable for 16 s with a 15 s lease: publishing stops; recovery keeps revocations."""
    camera = await streaming_camera(stack, video)
    keeper = await stack.add_manager()
    revoked = await stack.add_manager()
    await stack.revoke(revoked)
    await wait_grant(stack, revoked, "REVOKED")
    await wait_for(lambda: not revoked.agent.link_running, 5)
    version_before = stack.nvr.authz.version
    await wait_for(lambda: keeper.ready(stack.hub.publisher.g), 5)
    deliveries = DeliverySpy(keeper)

    await stack.stop_security()
    outage_started = time.monotonic()
    await wait_for(lambda: stack.hub.paused_reason == "LEASE_EXPIRED", 17)
    paused_after_s = time.monotonic() - outage_started
    assert paused_after_s <= 15.5, paused_after_s
    await wait_for(lambda: keeper.link is not None and keeper.link.state == "PAUSED", 2)
    assert keeper.link.verifier.g is None and keeper.link.verifier.pending_count == 0
    assert stack.nvr.status()["publishing"]["paused"] == "LEASE_EXPIRED"
    mark = len(deliveries.events)
    await asyncio.sleep(max(0.5, 16.0 - (time.monotonic() - outage_started)))
    assert len(deliveries.events) == mark

    await stack.restore_security()
    await wait_for(lambda: stack.hub.paused_reason is None, 10)
    await wait_for(keeper.ready, 10)
    await delivered_after(keeper, camera.id, 3)
    assert stack.nvr.authz.version >= version_before
    assert revoked.id not in stack.nvr.authz.active_managers()
    assert stack.nvr.authz.grant_version(revoked.id) is None
    assert await grant_status(stack, revoked) == "REVOKED"
    await asyncio.sleep(2.5)
    assert not revoked.agent.link_running and revoked.id not in stack.hub.sessions


async def test_join_exposes_no_current_or_future_secret_and_late_forgery_fails(stack, video, wire, caplog):
    """AT-15: BOOT carries only a disclosed checkpoint; no secret in status APIs or logs; post-disclosure forgery fails."""
    caplog.set_level(logging.DEBUG)
    camera = await streaming_camera(stack, video)
    first = await stack.add_manager()
    await delivered_after(first, camera.id, 3)
    second = await stack.add_manager()
    await delivered_after(second, camera.id, 3)
    publisher = stack.hub.publisher
    chain = publisher.chain
    boots = [(fields, t_rx) for name, fields, _, t_rx, _ in wire if name == "BOOT" and fields[8] == chain.e]
    assert boots
    for fields, _ in boots:
        u, a_u, issued_ns = fields[14], fields[15], fields[17]
        assert u > 0 and a_u == chain._value(u) and chain.schedule.disclosure_time(u) <= issued_ns

    raw_private = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    principals = [stack.nvr.enrollment, first.agent.enrollment, second.agent.enrollment, camera.agent.enrollment]
    secrets = {"K_view": publisher._view_secret.reveal(), "chain seed": bytes(chain._buf[-32:]),
               "future chain value": chain._value(chain.last_disclosed + 3),
               "last chain value": chain._value(stack.hub.params.L)}
    for enrollment in principals:
        secrets[f"{enrollment.role} private key"] = enrollment.identity().private_key.private_bytes(*raw_private)
    status, overview = await stack.sec.ui_call("GET", "/v1/security/overview")
    assert status == 200
    texts = {"NVR status": json.dumps(stack.nvr.status()), "M1 status": json.dumps(await first.status()),
             "M2 status": json.dumps(await second.status()), "camera status": json.dumps(await camera.status()),
             "Security overview": json.dumps(overview), "logs": caplog.text}
    for path in stack.paths.log_dir.glob("*"):
        texts[path.name] = path.read_text(errors="replace")
    for label, secret in secrets.items():
        for form in secret_forms(secret):
            for where, text in texts.items():
                assert form not in text, f"{label} exposed in {where}"

    link = second.link
    disclosed = [fields for name, fields, _, _, owner in wire if name == "DISCLOSE" and owner is link
                 and fields[2] == chain.e]
    _v, S, e, k, a_k = disclosed[-1]
    template = parse_data(next(f for name, f, _, _, owner in reversed(wire) if name == "DATA" and owner is link))[0]
    header = replace(template, i=k, q=template.q + 100_000, seq=template.seq + 100_000,
                     send_ns=chain.schedule.start(k) + 1_000_000)
    H = header.to_list()
    view_key = link.verifier._view_key
    ct = view_key._aes.encrypt(make_nonce(NONCE_PREFIX_VIEW, header.q), b"forged fragment", enc(H))
    deliveries = DeliverySpy(second)
    safety_fail = link.verifier.stats["safety_fail"]
    link.on_message(enc(["DATA", H, ct, media_tag(mac_key(S, e, k, a_k), H, ct)]), link.clock.monotonic_ns())
    assert link.verifier.stats["safety_fail"] == safety_fail + 1
    await asyncio.sleep(0.3)
    assert (header.stream_id, header.seq, header.kind) not in deliveries.keys()


# ---------------------------------------------------------------------------------------------- AT-16
async def test_disclosure_continues_without_video(stack):
    manager = await stack.add_manager()
    link = manager.link
    await wait_for(lambda: link.current_chain() is not None and link.current_chain().u > 0, 2)
    chain = link.current_chain()
    u0, disclosures0 = chain.u, link.verifier.stats["disclosures"]
    await asyncio.sleep(1.0)
    assert chain.u - u0 >= 15 and link.verifier.stats["disclosures"] - disclosures0 >= 15
    assert stack.hub.publisher.sealed == 0
    assert stack.nvr.status()["publishing"]["disclosureLateMs"]["p95"] < 50


async def test_chain_rollover_keeps_session_and_authenticates_last_fragments(short_chain_stack, video):
    stack = short_chain_stack
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    link = manager.link
    deliveries = DeliverySpy(manager)
    old = stack.hub.publisher.chain
    switch_ns = old.schedule.end_ns
    await wait_for(lambda: stack.hub.publisher.next_chain is not None, 15)
    new_e = stack.hub.publisher.next_chain.e
    await wait_for(lambda: new_e in link.verifier.chains, 5)
    lead_s = (switch_ns - link.clock.monotonic_ns()) / 1e9
    assert lead_s >= 5.0, lead_s
    await wait_for(lambda: stack.hub.publisher.chain.e == new_e, 15)
    await delivered_after(manager, camera.id, 5)
    assert manager.link is link and link.state == "READY" and link.close_code is None
    media_sends = [event.send_ns for event in deliveries.events if event.kind == KIND_MEDIA]
    last_old = max(s for s in media_sends if s < switch_ns)
    assert switch_ns - last_old <= 5 * stack.hub.params.delta_ns
    assert any(s >= switch_ns for s in media_sends)
    assert stack.nvr.status()["managers"]["ready"] == 1


async def test_sleep_wake_discards_and_starts_new_generation(stack, video):
    """Simulated: the watchdog reports a clock discontinuity (macOS sleep cannot be triggered by a test)."""
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 3)
    publisher = stack.hub.publisher
    g0, e0 = publisher.g, publisher.chain.e
    stack.hub.watchdog = FiredWatchdog()
    await wait_for(lambda: stack.hub.publisher.chain.e != e0 and stack.hub.publisher.g > g0, 5)
    await wait_for(lambda: manager.ready(stack.hub.publisher.g), 5)
    await delivered_after(manager, camera.id, 3)

    link = manager.link
    boots = link.boots
    link.watchdog = FiredWatchdog()
    await wait_for(lambda: link.boots > boots, 5)
    await delivered_after(manager, camera.id, 3)


async def test_early_disclosure_alert_starts_new_generation(stack, video):
    """Simulated: a valid, not yet disclosable chain value reaches the Manager (taken from NVR memory)."""
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 3)
    publisher = stack.hub.publisher
    chain = publisher.chain
    g0, e0 = publisher.g, chain.e
    link = manager.link
    i = chain.schedule.interval(link.clock.monotonic_ns())
    link.on_message(control("DISCLOSE", PROTOCOL_VERSION, link.S, chain.e, i, chain._value(i)),
                    link.clock.monotonic_ns())
    assert link.verifier.stats["early_disclosure"] == 1
    await wait_for(lambda: stack.hub.publisher.chain is not None and stack.hub.publisher.chain.e != e0, 5)
    assert stack.hub.publisher.g > g0
    await wait_for(lambda: manager.ready(stack.hub.publisher.g), 5)
    await delivered_after(manager, camera.id, 3)


# ---------------------------------------------------------------------------------------------- AT-17
async def test_blocked_disclosures_bounded_memory_and_revoke_while_waiting(stack, video):
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 3)
    link = manager.link
    verifier = link.verifier
    spy = Interceptor(link)
    deliveries = DeliverySpy(manager)

    flood = False

    def block(name, fields, raw, t_rx):
        if name == "DISCLOSE":
            return []
        if name == "DATA" and flood:
            H, ct, _tau = fields
            return [(raw, t_rx)] + [(enc(["DATA", H, ct, os.urandom(32)]), t_rx) for _ in range(5)]
        return None

    camera_key = ids.to_bytes(camera.id)
    peak = {"pending": 0, "bytes": 0}

    async def observe(seconds: float) -> None:
        started = time.monotonic()
        while time.monotonic() - started < seconds:
            peak["pending"] = max(peak["pending"], verifier.channels[camera_key].pending)
            peak["bytes"] = max(peak["bytes"], verifier.pending_bytes)
            await asyncio.sleep(0.01)

    spy.rewrite = block
    await asyncio.sleep(0.2)
    mark = len(deliveries.events)
    await observe(1.0)
    assert verifier.stats["expired_fail"] > 0, verifier.stats
    flood = True
    await observe(1.0)
    assert verifier.stats["dropped"] > 0, verifier.stats
    assert 0 < peak["pending"] <= 8 and peak["bytes"] <= 32 * 1024 * 1024, peak
    assert len(deliveries.events) == mark
    assert verifier.pending_count > 0

    await stack.revoke(manager)
    await wait_for(lambda: not manager.agent.link_running, 5)
    assert verifier.pending_count == 0 and verifier.g is None
    assert len(deliveries.events) == mark
    assert all(channel.init is None for channel in manager.agent.relay.channels.values())


# ---------------------------------------------------------------------------------------------- P5 operations
async def test_operator_rekey_rotates_view_key_without_interrupting(stack, video):
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 3)
    g0 = stack.hub.publisher.g
    link = manager.link
    status, reply = await stack.nvr_call("POST", "/rekey")
    assert status == 202 and reply["viewKeyGeneration"] == g0 + 1, reply
    await wait_for(lambda: manager.ready(g0 + 1), 5)
    await delivered_after(manager, camera.id, 3)
    assert manager.link is link
    publishing = stack.nvr.status()["publishing"]
    assert publishing["rekeys"] >= 1 and publishing["rekeyMs"]["p95"] < 3000, publishing


async def test_loop_boundary_keeps_every_fragment_but_reconnect_resets(stack, video, wire):
    """A loop is a new stream of the same source: no CHANNEL_RESET, the old stream's tail is still verified.

    An operator reconnect (like an input change) still sends CHANNEL_RESET and discards the channel queue.
    """
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    deliveries = DeliverySpy(manager)
    await delivered_after(manager, camera.id, 2)
    link = manager.link

    def received() -> list:
        return [parse_data(f)[0] for name, f, _, _, owner in wire if name == "DATA" and owner is link]

    await wait_for(lambda: len({h.stream_id for h in received()}) >= 3, 15)
    await asyncio.sleep(0.4)
    disclosed = link.current_chain().u
    received = received()
    delivered = set(deliveries.keys())
    lost = [(h.seq, h.kind, h.i) for h in received if h.i <= disclosed and (h.stream_id, h.seq, h.kind) not in delivered]
    assert not lost, (lost, dict(link.verifier.stats))
    assert link.verifier.stats.get("dropped", 0) == 0
    assert not [f for name, f, _, _, owner in wire if name == "CHANNEL_RESET" and owner is link]

    status, _ = await stack.nvr_call("POST", f"/channels/{camera.id}/reconnect")
    assert status == 200
    await wait_for(lambda: any(name == "CHANNEL_RESET" and owner is link for name, _, _, _, owner in wire), 10)
    await delivered_after(manager, camera.id, 3)


async def test_camera_reconnect_resets_channel_and_playback_continues(stack, video):
    camera = await streaming_camera(stack, video)
    manager = await stack.add_manager()
    await delivered_after(manager, camera.id, 3)
    relay = manager.agent.relay.channels[camera.id]
    before = relay.init.stream_id
    status, _ = await stack.nvr_call("POST", f"/channels/{camera.id}/reconnect")
    assert status == 200
    await wait_for(lambda: relay.init is not None and relay.init.stream_id != before, 10)
    await delivered_after(manager, camera.id, 3)
    frames = await manager.live_frames(camera.id, 3)
    assert frames[0][0]["kind"] == "init" and frames[0][0]["streamId"] != ids.to_str(before)
    assert all(h["streamId"] == frames[0][0]["streamId"] for h, _ in frames)
