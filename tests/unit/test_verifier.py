"""Manager verification pipeline (PRD §4.3) against the NVR publisher core on a virtual clock."""

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from nvrproto.aead import NONCE_PREFIX_VIEW, SealingKey, make_nonce
from nvrproto.cbor import enc
from nvrproto.clock import SleepWatchdog
from nvrproto.envelope import KIND_INIT, ViewHeader, control, parse, parse_data
from nvrproto.tesla import HashChain, TeslaParams, media_tag
from nvrproto.verifier import ChainAlert, Rejected, ResyncRequired, Stage

from tesla_harness import MS, Harness, delivered


def stages(events):
    return [event.stage for event in events if isinstance(event, Rejected)]


def test_normal_flow_releases_only_after_disclosure():
    h = Harness()
    h.boot()
    assert h.start_streams() == []
    assert delivered(h.advance(99 * MS)) == []  # inits sent in interval 1, D_1 = 100ms
    out = delivered(h.advance(2 * MS))
    assert {d.camera_id for d in out} == set(h.cameras)
    assert all(d.kind == KIND_INIT for d in out)
    envelope = h.seal(h.cameras[0])
    assert h.receive(envelope) == []
    assert delivered(h.advance(150 * MS))[0].seq == 1


def test_at14_safe_packet_boundary_with_one_ms_margin():
    """D_i = 100ms: receipt at 98.999ms waits, 99/100/101ms are rejected immediately."""
    h = Harness()
    h.boot()
    h.clock.set(h.T0 + 12 * MS)
    results = {}
    for label, t_rx in (("98.999", 98_999_000), ("99", 99 * MS), ("100", 100 * MS), ("101", 101 * MS)):
        envelope = h.seal(h.cameras[0], KIND_INIT if label == "98.999" else 1)
        assert envelope.i == 1 and envelope.deadline_ns == h.T0 + 100 * MS
        results[label] = h.receive(envelope, t_rx=h.T0 + t_rx)
    assert results["98.999"] == []
    for label in ("99", "100", "101"):
        assert stages(results[label]) == [Stage.SAFETY]
    assert h.verifier.pending_count == 1
    # deliberately delayed disclosure (300ms) still authenticates the safe packet
    h.clock.set(h.T0 + 300 * MS)
    released = delivered(h.disclose_due())
    assert len(released) == 1 and released[0].kind == KIND_INIT


def test_at07_aes_holder_cannot_forge_and_corrupted_gcm_is_rejected():
    h = Harness()
    h.boot()
    h.start_streams()
    h.advance(120 * MS)
    camera = h.cameras[0]
    good = h.seal(camera)
    _, fields = parse(good.data)
    header, H, ct, tau = parse_data(fields)

    # (a) attacker knows K_view: new plaintext + regenerated GCM tag, old tau
    aes = AESGCM(h.publisher._view_secret.reveal())
    forged_ct = aes.encrypt(make_nonce(NONCE_PREFIX_VIEW, header.q), b"evil fragment", enc(H))
    forged = enc(["DATA", H, forged_ct, tau])
    assert h.receive(forged) == []
    out = h.advance(120 * MS)
    assert Stage.HMAC in stages(out) and delivered(out) == []

    # (b) valid HMAC over a ciphertext whose GCM tag is corrupted
    second = h.seal(camera)
    _, fields = parse(second.data)
    header2, H2, ct2, _ = parse_data(fields)
    broken_ct = ct2[:-1] + bytes([ct2[-1] ^ 0x01])
    valid_tau = media_tag(h.chain.mac_key(header2.i), H2, broken_ct)
    assert h.receive(enc(["DATA", H2, broken_ct, valid_tau])) == []
    out = h.advance(120 * MS)
    assert Stage.AEAD in stages(out) and delivered(out) == []


def test_at08_two_channels_fake_lost_and_long_gap():
    h = Harness()
    h.boot()
    h.start_streams()
    h.advance(120 * MS)
    a, b = h.cameras
    h.receive(h.seal(a))
    h.receive(h.seal(b))
    released = delivered(h.advance(110 * MS))
    assert {d.camera_id for d in released} == {a, b}

    # fake disclosure does not advance the checkpoint
    chain_state = h.verifier.chains[h.chain.e]
    before = chain_state.u
    fake = control("DISCLOSE", 2, h.S, h.chain.e, before + 1, os.urandom(32))
    _, fields = parse(fake)
    assert stages(h.verifier.on_disclose(fields, h.clock.monotonic_ns())) == [Stage.CHAIN]
    assert chain_state.u == before

    # one disclosure lost: the next one recovers the missing interval
    h.receive(h.seal(a))
    h.advance(50 * MS, deliver_disclosures=False)
    h.receive(h.seal(a))
    released = delivered(h.advance(110 * MS))
    assert len(released) == 2

    # 33-interval gap -> queue cleared and BOOT resync requested
    h.receive(h.seal(b))
    h.advance(34 * 50 * MS, deliver_disclosures=False)
    out = h.advance(MS * 50)
    assert any(isinstance(e, ResyncRequired) for e in out)
    assert h.verifier.stats["resync_gap"] == 1
    assert h.verifier.pending_count == 0


def test_at09_duplicates_replays_and_unique_nonces(monkeypatch):
    seen: list[tuple[SealingKey, bytes, int]] = []  # holding the key object keeps its identity unique
    original = SealingKey.seal

    def recording_seal(self, counter, plaintext, aad):
        seen.append((self, self._prefix, counter))
        return original(self, counter, plaintext, aad)

    monkeypatch.setattr(SealingKey, "seal", recording_seal)
    h = Harness(cameras=[os.urandom(16) for _ in range(8)])
    h.boot()
    h.start_streams()
    envelope = h.seal(h.cameras[0])
    assert h.receive(envelope) == []
    assert stages(h.receive(envelope)) == [Stage.DUPLICATE]
    out = h.advance(200 * MS)
    assert [d.q for d in delivered(out) if d.camera_id == h.cameras[0] and d.kind != KIND_INIT] == [envelope.q]

    for _ in range(20):
        for camera in h.cameras:
            h.receive(h.seal(camera))
        h.advance(17 * MS)
    out = h.advance(200 * MS)
    replay_before_rekey = h.seal(h.cameras[1])

    # emergency restart / rekey: new view key generation
    h.publisher.rotate_view_key(h.publisher.g + 1)
    h.boot()
    assert stages(h.receive(replay_before_rekey)) == [Stage.HEADER]
    for camera in h.cameras:
        h.receive(h.seal(camera, KIND_INIT))
    h.advance(200 * MS)
    assert len(seen) == len(set(seen)), "key/nonce pair reused"


def test_no_duplicate_playback_of_committed_fragment():
    h = Harness()
    h.boot()
    h.start_streams()
    h.advance(120 * MS)
    envelope = h.seal(h.cameras[0])
    h.receive(envelope)
    first = delivered(h.advance(120 * MS))
    assert len(first) == 1
    h.verifier._seen.clear()  # even if the dedup window forgot it, q ordering blocks replay
    assert stages(h.receive(envelope)) == [Stage.SAFETY]


def test_at15_boot_contains_only_disclosed_values_and_post_disclosure_forgery_fails():
    h = Harness()
    h.advance(1_000 * MS)  # chain running, values disclosed by the timer
    r = os.urandom(32)
    boot = h.publisher.boot(h.M, r, 1)
    _, fields = parse(boot)
    u, a_u, issued = fields[14], fields[15], fields[17]
    assert u == h.chain.last_disclosed
    assert u <= h.chain.schedule.disclosable_upper(issued)
    current = h.chain.schedule.interval(issued)
    for i in range(u + 1, min(current + 5, h.params.L) + 1):
        assert h.chain._value(i) not in boot
    candidate = h.verifier.check_boot(fields, r, 1)
    assert h.verifier.verify_boot_chain(candidate)
    h.verifier.install_boot(candidate)
    h.verifier.set_channels([[c, b""] for c in h.cameras])

    # attacker uses a disclosed key to MAC a new fragment with a past sendNs
    i = u
    past_send = h.chain.schedule.start(i) + MS
    header = ViewHeader(h.S, h.cameras[0], os.urandom(16), h.publisher.g, h.chain.e, i, h.publisher.q_next + 10,
                        99, KIND_INIT, h.clock.wall_ms(), past_send, 0, 0)
    H = header.to_list()
    ct = AESGCM(h.publisher._view_secret.reveal()).encrypt(make_nonce(NONCE_PREFIX_VIEW, header.q), b"x", enc(H))
    tau = media_tag(h.chain.mac_key(i), H, ct)
    assert stages(h.receive(enc(["DATA", H, ct, tau]))) == [Stage.SAFETY]


def test_at16_disclosure_without_video_and_chain_rollover():
    h = Harness()
    h.boot()
    disclosed_before = h.chain.last_disclosed
    h.advance(500 * MS)
    assert h.chain.last_disclosed > disclosed_before  # no video, keys still disclosed


def test_at16_chain_rollover_keeps_both_generations_verifiable():
    short = Harness(params=TeslaParams(L=60))  # 3 s chain
    short.boot()
    short.start_streams()
    short.advance(short.chain.schedule.end_ns - 10 * MS - short.clock.monotonic_ns())
    nxt = HashChain.generate(short.S, short.params)
    short.publisher.stage_next_chain(nxt)
    r = os.urandom(32)
    _, fields = parse(short.publisher.boot(short.M, r, 1, chain=nxt))
    candidate = short.verifier.check_boot(fields, r, 1)
    short.verifier.install_boot(candidate)
    short.disclose_due()
    last_old = short.seal(short.cameras[0], KIND_INIT)
    assert last_old.e == short.chain.e and last_old.i == short.params.L
    short.receive(last_old)
    short.clock.set(nxt.schedule.T0 + MS)
    first_new = short.seal(short.cameras[1], KIND_INIT)
    assert first_new.e == nxt.e and first_new.i == 1
    short.receive(first_new)
    out = delivered(short.advance(200 * MS))
    assert {(d.camera_id, d.i) for d in out} == {(short.cameras[0], short.params.L), (short.cameras[1], 1)}
    assert short.verifier.stats["resync_gap"] == 0


def test_at16_early_disclosure_halts_generation():
    h = Harness()
    h.boot()
    h.start_streams()
    k = h.chain.schedule.interval(h.clock.monotonic_ns()) + 1
    early = control("DISCLOSE", 2, h.S, h.chain.e, k, h.chain._value(k))
    _, fields = parse(early)
    out = h.verifier.on_disclose(fields, h.clock.monotonic_ns())
    assert any(isinstance(e, ChainAlert) for e in out)
    assert any(isinstance(e, ResyncRequired) for e in out)
    assert h.verifier.pending_count == 0
    assert stages(h.receive(h.seal(h.cameras[0]))) == [Stage.HEADER]


def test_at16_sleep_watchdog_detects_clock_divergence():
    awake = [0]
    boot = [0]
    dog = SleepWatchdog(threshold_ns=1_000 * MS, awake_clock=lambda: awake[0], boot_clock=lambda: boot[0])
    awake[0] += 1_000 * MS
    boot[0] += 1_000 * MS
    assert not dog.check()
    awake[0] += 10 * MS
    boot[0] += 30_000 * MS  # machine slept 30s: sleep-inclusive clock jumped
    assert dog.check()


def test_at17_blocked_disclosure_queue_limits_and_revocation():
    h = Harness()
    h.boot()
    h.start_streams()
    out = h.advance(600 * MS, deliver_disclosures=False)
    out += h.verifier.expire()
    assert delivered(out) == [] and h.verifier.pending_count == 0
    assert Stage.EXPIRED in stages(out)

    for _ in range(12):
        h.receive(h.seal(h.cameras[0]))
    assert h.verifier.channels[h.cameras[0]].pending <= 8
    assert h.verifier.pending_bytes < 32 * 1024 * 1024

    h.verifier.discard_all()  # revoked while waiting
    assert h.verifier.pending_count == 0
    assert delivered(h.advance(300 * MS)) == []


def test_boot_rejects_wrong_nonce_stale_and_parameter_mismatch():
    import pytest
    from nvrproto.verifier import BootError

    h = Harness()
    r = os.urandom(32)
    _, fields = parse(h.publisher.boot(h.M, r, 5))
    with pytest.raises(BootError):
        h.verifier.check_boot(fields, os.urandom(32), 5)
    with pytest.raises(BootError):
        h.verifier.check_boot(fields, r, 6)
    h.clock.advance(2_001 * MS)
    with pytest.raises(BootError):
        h.verifier.check_boot(fields, r, 5)
    other = Harness()
    bad = list(fields)
    bad[12] = 1000  # L differs from pinned value
    other.clock.set(h.clock.monotonic_ns() - 2_001 * MS)
    with pytest.raises(BootError):
        other.verifier.check_boot(bad, r, 5)


def test_no_signature_primitives_used_in_media_path():
    import nvrproto.envelope as envelope_module
    import nvrproto.publisher as publisher_module
    import nvrproto.verifier as verifier_module

    for module in (envelope_module, publisher_module, verifier_module):
        source = open(module.__file__).read()
        assert "ed25519" not in source.lower() and ".sign(" not in source
    assert hashlib  # imported for parity with integration counters
