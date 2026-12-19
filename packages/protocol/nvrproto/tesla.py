"""TESLA hash chain, interval schedule and delayed-disclosure guard (PRD P3/P4).

    F_e(x)  = SHA256(enc(["NVR/chain/v2", S, e, x]))
    a_(L+1) = eta ; a_i = F_e(a_(i+1)) ; A0 = a_0
    Kmac_i  = HMAC-SHA256(a_i, enc(["NVR/TESLA/mac/v2", S, e, i]))
    i(t) = 1 + floor((t - T0)/delta) ; B_i = T0 + (i-1)delta ; D_i = B_i + d*delta
    j(t) = min(L, max(0, i(t) - d))
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import os
from dataclasses import dataclass, field

from . import cryptostats, ids
from .cbor import bstr_header, enc
from .secret import SecretBytes

DOMAIN_CHAIN = "NVR/chain/v2"
DOMAIN_MAC = "NVR/TESLA/mac/v2"
DOMAIN_MEDIA = "NVR/media/v2"
VALUE_BYTES = 32
MAX_RECOVERY_GAP = 32


@dataclass(frozen=True)
class TeslaParams:
    delta_ns: int = 50_000_000
    d: int = 2
    L: int = 72_000
    safety_margin_ns: int = 1_000_000

    def __post_init__(self) -> None:
        if self.delta_ns <= 0 or self.d < 1 or self.L < 1 or self.safety_margin_ns < 0:
            raise ValueError("invalid TESLA parameters")


@dataclass(frozen=True)
class Schedule:
    T0: int
    params: TeslaParams

    def interval(self, t_ns: int) -> int:
        return 1 + (t_ns - self.T0) // self.params.delta_ns

    def start(self, i: int) -> int:
        return self.T0 + (i - 1) * self.params.delta_ns

    def disclosure_time(self, i: int) -> int:
        return self.start(i) + self.params.d * self.params.delta_ns

    def disclosable_upper(self, t_ns: int) -> int:
        return min(self.params.L, max(0, self.interval(t_ns) - self.params.d))

    @property
    def end_ns(self) -> int:
        """End of interval L (start of the next generation)."""
        return self.T0 + self.params.L * self.params.delta_ns

    def in_range(self, i: int) -> bool:
        return 1 <= i <= self.params.L


class ChainHasher:
    """F_e with the constant CBOR prefix precomputed (checked against `enc` in tests)."""

    def __init__(self, S: bytes, e: bytes) -> None:
        self._prefix = enc([DOMAIN_CHAIN, S, e, b""])[:-1] + bstr_header(VALUE_BYTES)

    def step(self, x: bytes) -> bytes:
        cryptostats.count(cryptostats.CHAIN_SHA256)
        return hashlib.sha256(self._prefix + x).digest()

    def iterate(self, x: bytes, n: int) -> bytes:
        cryptostats.count(cryptostats.CHAIN_SHA256, max(0, n))
        for _ in range(n):
            x = hashlib.sha256(self._prefix + x).digest()
        return x


def chain_step_reference(S: bytes, e: bytes, x: bytes) -> bytes:
    return hashlib.sha256(enc([DOMAIN_CHAIN, S, e, x])).digest()


def mac_key(S: bytes, e: bytes, i: int, a_i: bytes) -> bytes:
    cryptostats.count(cryptostats.HMAC_MAC_KEY)
    return hmac.new(a_i, enc([DOMAIN_MAC, S, e, i]), hashlib.sha256).digest()


def media_tag(kmac: bytes, header: list, ciphertext: bytes) -> bytes:
    cryptostats.count(cryptostats.HMAC_MEDIA_TAG)
    return hmac.new(kmac, enc([DOMAIN_MEDIA, header, ciphertext]), hashlib.sha256).digest()


class EarlyDisclosureError(RuntimeError):
    pass


class HashChain:
    """NVR-side chain for one generation. Values leave only through `disclose`."""

    def __init__(self, S: bytes, e: bytes, params: TeslaParams, seed: SecretBytes) -> None:
        if len(seed) != VALUE_BYTES:
            raise ValueError("chain seed must be 32 bytes")
        self.S = S
        self.e = e
        self.params = params
        hasher = ChainHasher(S, e)
        L = params.L
        buf = bytearray(VALUE_BYTES * (L + 2))
        x = seed.reveal()
        buf[VALUE_BYTES * (L + 1):] = x
        for i in range(L, -1, -1):
            x = hasher.step(x)
            buf[VALUE_BYTES * i:VALUE_BYTES * (i + 1)] = x
        self._buf = buf
        self.anchor = bytes(buf[0:VALUE_BYTES])
        self.schedule: Schedule | None = None
        self.last_disclosed = 0

    @classmethod
    def generate(cls, S: bytes, params: TeslaParams) -> "HashChain":
        return cls(S, ids.new_uuid(), params, SecretBytes(os.urandom(VALUE_BYTES)))

    def __repr__(self) -> str:
        return f"HashChain(e={ids.short(self.e)}, L={self.params.L}, last_disclosed={self.last_disclosed})"

    def activate(self, T0: int) -> None:
        self.schedule = Schedule(T0, self.params)

    def _value(self, i: int) -> bytes:
        return bytes(self._buf[VALUE_BYTES * i:VALUE_BYTES * (i + 1)])

    def mac_key(self, i: int) -> bytes:
        """Kmac_i for tagging inside the NVR; never transmitted."""
        if not 1 <= i <= self.params.L:
            raise ValueError("interval out of range")
        return mac_key(self.S, self.e, i, self._value(i))

    def disclose(self, i: int, now_ns: int) -> bytes:
        """Single exit point for chain values: refuses before D_i (no early disclosure)."""
        if self.schedule is None:
            raise EarlyDisclosureError("chain not active")
        if not 1 <= i <= self.params.L:
            raise ValueError("interval out of range")
        if now_ns < self.schedule.disclosure_time(i):
            raise EarlyDisclosureError(f"a_{i} not disclosable before D_i")
        return self._value(i)

    def checkpoint(self, now_ns: int) -> tuple[int, bytes]:
        """Last value actually disclosed, or (0, A0)."""
        if self.last_disclosed == 0:
            return 0, self.anchor
        return self.last_disclosed, self.disclose(self.last_disclosed, now_ns)

    def destroy(self) -> None:
        for index in range(len(self._buf)):
            self._buf[index] = 0


class DisclosureStatus(enum.Enum):
    ACCEPTED = "ACCEPTED"
    STALE = "STALE"
    INVALID = "INVALID"
    GAP = "GAP"
    EARLY = "EARLY"
    OUT_OF_RANGE = "OUT_OF_RANGE"


@dataclass
class DisclosureResult:
    status: DisclosureStatus
    recovered: dict[int, bytes] = field(default_factory=dict)


class ChainVerifier:
    """Manager-side view of one chain generation."""

    def __init__(self, S: bytes, e: bytes, schedule: Schedule, anchor: bytes,
                 checkpoint_index: int = 0, checkpoint_value: bytes | None = None) -> None:
        self.S = S
        self.e = e
        self.schedule = schedule
        self.anchor = anchor
        self.hasher = ChainHasher(S, e)
        self.u = checkpoint_index
        self.a_u = checkpoint_value if checkpoint_value is not None else anchor
        self.halted = False

    def anchor_matches(self, u: int, a_u: bytes) -> bool:
        return hmac.compare_digest(self.hasher.iterate(a_u, u), self.anchor)

    def consistent_with(self, u: int, a_u: bytes) -> bool:
        if u >= self.u:
            return hmac.compare_digest(self.hasher.iterate(a_u, u - self.u), self.a_u)
        return hmac.compare_digest(self.hasher.iterate(self.a_u, self.u - u), a_u)

    def accept(self, k: int, a_k: bytes, t_rx: int) -> DisclosureResult:
        if self.halted:
            return DisclosureResult(DisclosureStatus.INVALID)
        if not self.schedule.in_range(k) or len(a_k) != VALUE_BYTES:
            return DisclosureResult(DisclosureStatus.OUT_OF_RANGE)
        if k <= self.u:
            return DisclosureResult(DisclosureStatus.STALE)
        if k - self.u > MAX_RECOVERY_GAP:
            return DisclosureResult(DisclosureStatus.GAP)
        recovered: dict[int, bytes] = {}
        x = a_k
        for i in range(k, self.u, -1):
            recovered[i] = x
            x = self.hasher.step(x)
        if not hmac.compare_digest(x, self.a_u):
            return DisclosureResult(DisclosureStatus.INVALID)
        if t_rx < self.schedule.disclosure_time(k):
            self.halted = True
            return DisclosureResult(DisclosureStatus.EARLY)
        self.u, self.a_u = k, a_k
        return DisclosureResult(DisclosureStatus.ACCEPTED, recovered)
