"""NVR-side P2 verification of one camera stream (pure logic)."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from .aead import NONCE_PREFIX_UP, OpeningKey
from .clock import Clock
from .envelope import KIND_INIT, MessageError, UpHeader, open_up, parse_up
from .secret import SecretBytes

CAPTURE_SKEW_MS = 10_000
MAX_FRAGMENT_DURATION_US = 10_000_000


class IngestReject(Exception):
    def __init__(self, stage: str, reason: str) -> None:
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


@dataclass(frozen=True)
class VerifiedFragment:
    header: UpHeader
    fragment: bytes


class IngestStream:
    def __init__(self, S: bytes, C: bytes, stream_id: bytes, clock: Clock) -> None:
        self.S = S
        self.C = C
        self.stream_id = stream_id
        self.clock = clock
        self._keys: dict[bytes, OpeningKey] = {}
        self._pending_keys: dict[bytes, OpeningKey] = {}
        self.active_u: bytes | None = None
        self.last_seq = -1
        self.init_seen = False
        self.closed = False

    def offer_key(self, u: bytes, key: SecretBytes) -> None:
        self._pending_keys[u] = OpeningKey(key, NONCE_PREFIX_UP)

    def activate_key(self, u: bytes) -> None:
        """The previous key stays valid until the first fragment sealed under `u` arrives."""
        key = self._pending_keys.pop(u, None)
        if key is None:
            raise IngestReject("KEY", "unknown key acknowledged")
        self._keys[u] = key
        self.active_u = u

    def verify(self, fields: list) -> VerifiedFragment:
        if self.closed:
            raise IngestReject("STREAM", "stream closed")
        try:
            header, ciphertext, aad = parse_up(fields)
        except MessageError as exc:
            raise IngestReject("FORMAT", str(exc)) from exc
        if header.S != self.S:
            raise IngestReject("HEADER", "wrong NVR")
        if header.C != self.C:
            raise IngestReject("HEADER", "camera id does not match the mTLS identity")
        if header.stream_id != self.stream_id:
            raise IngestReject("HEADER", "inactive stream")
        key = self._keys.get(header.u)
        if key is None:
            raise IngestReject("KEY", "inactive ingest key")
        if header.seq <= self.last_seq:
            raise IngestReject("ORDER", "sequence number did not increase")
        if header.kind == KIND_INIT:
            if header.seq != 0 or self.init_seen:
                raise IngestReject("ORDER", "init must be the first fragment")
        elif not self.init_seen:
            raise IngestReject("ORDER", "media before init")
        if abs(header.capture_ms - self.clock.wall_ms()) > CAPTURE_SKEW_MS:
            raise IngestReject("TIME", "capture time outside allowed range")
        if header.duration_us > MAX_FRAGMENT_DURATION_US:
            raise IngestReject("TIME", "fragment duration too long")
        try:
            fragment = open_up(key, header, ciphertext, aad)
        except InvalidTag as exc:
            raise IngestReject("TAG", "AES-GCM tag verification failed") from exc
        self.last_seq = header.seq
        if header.kind == KIND_INIT:
            self.init_seen = True
        if header.u == self.active_u and len(self._keys) > 1:
            self._keys = {header.u: key}
        return VerifiedFragment(header, fragment)
