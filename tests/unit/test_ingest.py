"""P2 ingest verification on the NVR (real AES-256-GCM, virtual clock)."""

import pytest

from nvrproto.aead import NONCE_PREFIX_UP, SealingKey, random_key
from nvrproto.cbor import dec, enc
from nvrproto.clock import FakeClock
from nvrproto.envelope import KIND_INIT, KIND_MEDIA, UpHeader, seal_up
from nvrproto.ids import new_uuid
from nvrproto.ingest import CAPTURE_SKEW_MS, IngestReject, IngestStream


class Camera:
    def __init__(self, S: bytes, clock: FakeClock) -> None:
        self.S, self.C, self.stream_id, self.clock = S, new_uuid(), new_uuid(), clock
        self.seq = 0
        self.rekey()

    def rekey(self) -> None:
        self.u = new_uuid()
        self.secret = random_key()
        self.key = SealingKey(self.secret, NONCE_PREFIX_UP, self.clock.monotonic_ns())

    def header(self, kind: int, **overrides) -> UpHeader:
        values = dict(S=self.S, C=self.C, stream_id=self.stream_id, u=self.u, seq=self.seq, kind=kind,
                      capture_ms=self.clock.wall_ms(), pts_us=self.seq * 200_000, duration_us=200_000)
        values.update(overrides)
        return UpHeader(**values)

    def send(self, kind: int = KIND_MEDIA, payload: bytes = b"fragment", **overrides) -> list:
        header = self.header(kind, **overrides)
        self.seq = header.seq + 1
        return dec(seal_up(self.key, header, payload))


@pytest.fixture
def setup():
    clock = FakeClock()
    S = new_uuid()
    camera = Camera(S, clock)
    stream = IngestStream(S, camera.C, camera.stream_id, clock)
    stream.offer_key(camera.u, camera.secret)
    stream.activate_key(camera.u)
    return camera, stream


def reject_stage(stream: IngestStream, fields: list) -> str:
    with pytest.raises(IngestReject) as info:
        stream.verify(fields)
    return info.value.stage


def test_init_then_media_roundtrip(setup):
    camera, stream = setup
    init = stream.verify(camera.send(KIND_INIT, b"init"))
    media = stream.verify(camera.send(KIND_MEDIA, b"moof+mdat"))
    assert (init.fragment, media.fragment) == (b"init", b"moof+mdat")
    assert media.header.seq == 1


def test_media_before_init_and_late_init_are_rejected(setup):
    camera, stream = setup
    assert reject_stage(stream, camera.send(KIND_MEDIA)) == "ORDER"  # seq 0 but not an init
    assert reject_stage(stream, camera.send(KIND_INIT)) == "ORDER"  # init with seq 1

    camera.rekey()  # a fresh key may start again at seq 0
    camera.seq = 0
    stream.offer_key(camera.u, camera.secret)
    stream.activate_key(camera.u)
    stream.verify(camera.send(KIND_INIT))
    assert reject_stage(stream, camera.send(KIND_INIT)) == "ORDER"  # second init


def test_replay_and_reordering_are_rejected(setup):
    camera, stream = setup
    stream.verify(camera.send(KIND_INIT))
    first = camera.send()
    stream.verify(first)
    assert reject_stage(stream, first) == "ORDER"
    held = camera.send()
    stream.verify(camera.send())
    assert reject_stage(stream, held) == "ORDER"


def test_identity_and_stream_binding(setup):
    camera, stream = setup
    stream.verify(camera.send(KIND_INIT))
    assert reject_stage(stream, camera.send(C=new_uuid())) == "HEADER"
    assert reject_stage(stream, camera.send(S=new_uuid())) == "HEADER"
    assert reject_stage(stream, camera.send(stream_id=new_uuid())) == "HEADER"
    assert reject_stage(stream, camera.send(u=new_uuid())) == "KEY"


def test_tampering_is_detected(setup):
    camera, stream = setup
    stream.verify(camera.send(KIND_INIT))
    U, ciphertext = camera.send()
    flipped = bytearray(ciphertext)
    flipped[-1] ^= 0x01
    assert reject_stage(stream, [U, bytes(flipped)]) == "TAG"
    U, ciphertext = camera.send()
    U[9] += 1  # captureMs is bound through the AAD
    assert reject_stage(stream, [U, ciphertext]) == "TAG"
    U, ciphertext = camera.send()
    assert reject_stage(stream, [U, ciphertext[:-1]]) == "TAG"


def test_capture_time_window(setup):
    camera, stream = setup
    stream.verify(camera.send(KIND_INIT))
    late = camera.clock.wall_ms() - CAPTURE_SKEW_MS - 1
    assert reject_stage(stream, camera.send(capture_ms=late)) == "TIME"
    assert stream.verify(camera.send(capture_ms=camera.clock.wall_ms() - CAPTURE_SKEW_MS)).header.seq > 0


def test_malformed_messages(setup):
    camera, stream = setup
    U, ciphertext = camera.send(KIND_INIT)
    assert reject_stage(stream, [U[:-1], ciphertext]) == "FORMAT"
    assert reject_stage(stream, [U, ciphertext[:15]]) == "FORMAT"
    assert reject_stage(stream, [U]) == "FORMAT"
    U[2] = "view"
    assert reject_stage(stream, [U, ciphertext]) == "FORMAT"


def test_key_rotation_keeps_old_key_until_new_key_is_used(setup):
    camera, stream = setup
    stream.verify(camera.send(KIND_INIT))
    old_u, old_key = camera.u, camera.key
    camera.rekey()
    stream.offer_key(camera.u, camera.secret)
    stream.activate_key(camera.u)

    new_u, new_key = camera.u, camera.key
    camera.u, camera.key = old_u, old_key
    stream.verify(camera.send())  # in flight under the old key
    camera.u, camera.key = new_u, new_key
    stream.verify(camera.send())
    camera.u, camera.key = old_u, old_key
    assert reject_stage(stream, camera.send()) == "KEY"


def test_unknown_key_activation_and_closed_stream(setup):
    camera, stream = setup
    with pytest.raises(IngestReject):
        stream.activate_key(new_uuid())
    stream.closed = True
    assert reject_stage(stream, camera.send(KIND_INIT)) == "STREAM"


def test_aad_is_the_encoded_header(setup):
    camera, stream = setup
    U, _ = camera.send(KIND_INIT)
    assert enc(U) == enc(UpHeader.from_list(U).to_list())
