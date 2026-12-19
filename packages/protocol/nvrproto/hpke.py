"""HPKE Base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.

Uses pyca/cryptography's RFC 9180 implementation. The public `Suite.encrypt`
has no AAD argument, so the AAD-capable binding is used; `self_test` checks it
against the official RFC 9180 test vector before use.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.bindings._rust import openssl as _rust_openssl
from cryptography.hazmat.primitives import hpke as _hpke
from cryptography.hazmat.primitives.asymmetric import x25519

from . import cryptostats

SUITE = _hpke.Suite(_hpke.KEM.X25519, _hpke.KDF.HKDF_SHA256, _hpke.AEAD.AES_256_GCM)
ENC_LENGTH = 32


def seal(recipient: x25519.X25519PublicKey, plaintext: bytes, info: bytes, aad: bytes) -> bytes:
    """Returns enc || ciphertext."""
    cryptostats.count(cryptostats.HPKE_SEAL)
    return _rust_openssl.hpke._encrypt_with_aad(SUITE, plaintext, recipient, info, aad)


def open_sealed(recipient: x25519.X25519PrivateKey, sealed: bytes, info: bytes, aad: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if info/aad/ciphertext do not match."""
    cryptostats.count(cryptostats.HPKE_OPEN)
    return _rust_openssl.hpke._decrypt_with_aad(SUITE, sealed, recipient, info, aad)


def self_test(vector_path: Path) -> None:
    vector = json.loads(vector_path.read_text())
    if (vector["mode"], vector["kem_id"], vector["kdf_id"], vector["aead_id"]) != (0, 0x20, 1, 2):
        raise RuntimeError("unexpected HPKE vector suite")
    private = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(vector["skRm"]))
    if private.public_key().public_bytes_raw().hex() != vector["pkRm"]:
        raise RuntimeError("HPKE vector key mismatch")
    entry = vector["encryption"]
    plaintext = open_sealed(private, bytes.fromhex(vector["enc"]) + bytes.fromhex(entry["ct"]),
                            bytes.fromhex(vector["info"]), bytes.fromhex(entry["aad"]))
    if plaintext != bytes.fromhex(entry["pt"]):
        raise RuntimeError("HPKE RFC 9180 vector mismatch")
