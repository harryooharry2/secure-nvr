"""AES-256-GCM with PRD nonce layout: prefix(4) || uint64be(counter).

`SealingKey` enforces strictly increasing counters (no key/nonce reuse) and the
P5 usage limit of 2^20 encryptions per key.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import cryptostats
from .secret import SecretBytes

NONCE_PREFIX_UP = b"\x00\x00\x00\x01"
NONCE_PREFIX_VIEW = b"\x00\x00\x00\x02"
KEY_BYTES = 32
TAG_BYTES = 16
MAX_KEY_USES = 1 << 20
ROTATION_MARGIN = 1024
MAX_KEY_AGE_NS = 3600 * 1_000_000_000


class NonceReuseError(RuntimeError):
    pass


class KeyExhaustedError(RuntimeError):
    pass


def random_key() -> SecretBytes:
    return SecretBytes(os.urandom(KEY_BYTES))


def make_nonce(prefix: bytes, counter: int) -> bytes:
    if len(prefix) != 4:
        raise ValueError("nonce prefix must be 4 bytes")
    if not 0 <= counter < (1 << 64):
        raise ValueError("counter out of range")
    return prefix + counter.to_bytes(8, "big")


class SealingKey:
    def __init__(self, key: SecretBytes, prefix: bytes, created_ns: int) -> None:
        if len(key) != KEY_BYTES:
            raise ValueError("AES-256 key must be 32 bytes")
        self._aes = AESGCM(key.reveal())
        self._prefix = prefix
        self._last_counter = -1
        self.uses = 0
        self.created_ns = created_ns

    def seal(self, counter: int, plaintext: bytes, aad: bytes) -> bytes:
        if counter <= self._last_counter:
            raise NonceReuseError("counter must strictly increase")
        if self.uses >= MAX_KEY_USES:
            raise KeyExhaustedError("key reached 2^20 encryptions")
        self._last_counter = counter
        self.uses += 1
        cryptostats.count(cryptostats.AES_GCM_SEAL)
        return self._aes.encrypt(make_nonce(self._prefix, counter), plaintext, aad)

    def needs_rotation(self, now_ns: int) -> bool:
        return self.uses >= MAX_KEY_USES - ROTATION_MARGIN or now_ns - self.created_ns >= MAX_KEY_AGE_NS


class OpeningKey:
    def __init__(self, key: SecretBytes, prefix: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise ValueError("AES-256 key must be 32 bytes")
        self._aes = AESGCM(key.reveal())
        self._prefix = prefix

    def open(self, counter: int, ciphertext: bytes, aad: bytes) -> bytes:
        """Raises cryptography.exceptions.InvalidTag on authentication failure."""
        cryptostats.count(cryptostats.AES_GCM_OPEN)
        return self._aes.decrypt(make_nonce(self._prefix, counter), ciphertext, aad)
