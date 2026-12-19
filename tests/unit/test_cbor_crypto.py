"""Deterministic CBOR, message schemas, AES-256-GCM nonce rules and HPKE (RFC 9180)."""

import os
import pickle
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519

from nvrproto import PROTOCOL_VERSION, hpke
from nvrproto.aead import (
    MAX_KEY_AGE_NS, MAX_KEY_USES, NONCE_PREFIX_UP, NONCE_PREFIX_VIEW, KeyExhaustedError, NonceReuseError,
    OpeningKey, SealingKey, make_nonce, random_key,
)
from nvrproto.cbor import MAX_MESSAGE_BYTES, CborError, bstr_header, dec, enc
from nvrproto.envelope import KIND_MEDIA, MessageError, UpHeader, control, open_up, parse, parse_up, seal_up
from nvrproto.secret import SecretBytes

HPKE_VECTOR = Path(__file__).parents[2] / "contracts/vectors/hpke_rfc9180_base_x25519_sha256_aes256gcm.json"


def test_cbor_roundtrip_and_shortest_form():
    obj = ["BOOT", 2, b"\x00" * 16, 23, 24, 2**32, "x", [1, [b""]]]
    assert dec(enc(obj)) == obj
    assert enc([24]) == bytes([0x81, 0x18, 24])
    assert enc((1, 2)) == enc([1, 2])


@pytest.mark.parametrize("raw", [
    bytes([0x81, 0x18, 0x05]),        # non-shortest integer
    bytes([0x9f, 0x01, 0xff]),        # indefinite-length array
    bytes([0x81, 0xf9, 0x3c, 0x00]),  # float
    bytes([0x81, 0xa0]),              # map
    bytes([0x81, 0xc1, 0x01]),        # tag
    bytes([0x81, 0x20]),              # negative integer
    bytes([0x81, 0x01, 0x00]),        # trailing bytes
    bytes([0x01]),                    # not an array
    bytes([0x82, 0x01]),              # truncated
])
def test_cbor_rejects_non_canonical(raw):
    with pytest.raises(CborError):
        dec(raw)


def test_cbor_encoder_rejects_unsupported_values():
    for value in ([-1], [1.5], [{"a": 1}], [None], [2**64]):
        with pytest.raises(CborError):
            enc(value)


def test_cbor_size_limit():
    with pytest.raises(CborError):
        dec(b"\x81" + b"\x00" * MAX_MESSAGE_BYTES)


@pytest.mark.parametrize("length", [0, 23, 24, 255, 256, 65535, 65536])
def test_bstr_header_matches_encoder(length):
    assert enc([b"\x00" * length])[1:] == bstr_header(length) + b"\x00" * length


def test_control_schema_rejects_extra_fields_wrong_types_and_version():
    S, C, stream = os.urandom(16), os.urandom(16), os.urandom(16)
    raw = control("UPACK", PROTOCOL_VERSION, S, C, stream, 1, 2)
    name, fields = parse(raw)
    assert name == "UPACK" and fields == [PROTOCOL_VERSION, S, C, stream, 1, 2]
    with pytest.raises(MessageError):
        parse(enc(["UPACK", PROTOCOL_VERSION, S, C, stream, 1, 2, 3]))
    with pytest.raises(MessageError):
        parse(enc(["UPACK", PROTOCOL_VERSION, os.urandom(15), C, stream, 1, 2]))
    with pytest.raises(MessageError):
        parse(enc(["UPACK", PROTOCOL_VERSION + 1, S, C, stream, 1, 2]))
    with pytest.raises(MessageError):
        parse(enc(["NOPE", PROTOCOL_VERSION]))
    with pytest.raises(MessageError):
        control("UPACK", PROTOCOL_VERSION, S, C, stream, 1)


def test_nonce_layout():
    assert make_nonce(NONCE_PREFIX_UP, 1) == bytes.fromhex("00000001" "0000000000000001")
    assert make_nonce(NONCE_PREFIX_VIEW, 2**64 - 1) == bytes.fromhex("00000002" "ffffffffffffffff")
    with pytest.raises(ValueError):
        make_nonce(NONCE_PREFIX_UP, 2**64)


def test_sealing_key_refuses_nonce_reuse_and_exhaustion():
    key = SealingKey(random_key(), NONCE_PREFIX_UP, created_ns=0)
    key.seal(0, b"a", b"")
    with pytest.raises(NonceReuseError):
        key.seal(0, b"b", b"")
    assert not key.needs_rotation(0)
    key.uses = MAX_KEY_USES
    with pytest.raises(KeyExhaustedError):
        key.seal(5, b"c", b"")
    assert key.needs_rotation(0)


def test_sealing_key_rotates_after_one_hour():
    key = SealingKey(random_key(), NONCE_PREFIX_VIEW, created_ns=0)
    assert not key.needs_rotation(MAX_KEY_AGE_NS - 1)
    assert key.needs_rotation(MAX_KEY_AGE_NS)


def test_nonce_prefix_separates_directions():
    secret = random_key()
    sealed = SealingKey(secret, NONCE_PREFIX_UP, 0).seal(7, b"frame", b"aad")
    assert OpeningKey(secret, NONCE_PREFIX_UP).open(7, sealed, b"aad") == b"frame"
    with pytest.raises(InvalidTag):
        OpeningKey(secret, NONCE_PREFIX_VIEW).open(7, sealed, b"aad")


def test_up_envelope_roundtrip_and_tamper_detection():
    secret = random_key()
    sealer = SealingKey(secret, NONCE_PREFIX_UP, 0)
    opener = OpeningKey(secret, NONCE_PREFIX_UP)
    header = UpHeader(os.urandom(16), os.urandom(16), os.urandom(16), os.urandom(16), 3, KIND_MEDIA,
                      1_800_000_000_000, 600_000, 200_000)
    name, fields = parse(seal_up(sealer, header, b"fragment"))
    assert name == "UP"
    parsed, ciphertext, aad = parse_up(fields)
    assert parsed == header and open_up(opener, parsed, ciphertext, aad) == b"fragment"

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    with pytest.raises(InvalidTag):
        open_up(opener, parsed, bytes(tampered), aad)

    moved = UpHeader(header.S, header.C, header.stream_id, header.u, header.seq, header.kind,
                     header.capture_ms + 1, header.pts_us, header.duration_us)
    with pytest.raises(InvalidTag):
        open_up(opener, moved, ciphertext, enc(moved.to_list()))


def test_hpke_rfc9180_vector():
    hpke.self_test(HPKE_VECTOR)


def test_hpke_binds_info_and_aad():
    recipient = x25519.X25519PrivateKey.generate()
    sealed = hpke.seal(recipient.public_key(), b"pkcs8", b"info", b"aad")
    assert hpke.open_sealed(recipient, sealed, b"info", b"aad") == b"pkcs8"
    for info, aad in ((b"other", b"aad"), (b"info", b"other")):
        with pytest.raises(InvalidTag):
            hpke.open_sealed(recipient, sealed, info, aad)
    with pytest.raises(InvalidTag):
        hpke.open_sealed(x25519.X25519PrivateKey.generate(), sealed, b"info", b"aad")


def test_secret_bytes_never_reveals_value():
    secret = SecretBytes(b"\x11" * 32)
    for rendered in (repr(secret), str(secret), f"{secret}", f"{secret!r}"):
        assert "11" not in rendered and "\\x11" not in rendered
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    assert secret == SecretBytes(b"\x11" * 32) and secret != SecretBytes(b"\x22" * 32)
