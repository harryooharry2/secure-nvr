"""Manager-side P4 verification pipeline (PRD §4.3).

receive -> safe-packet test -> wait for disclosure -> chain check -> HMAC -> GCM -> commit.
Nothing is released for playback before every step succeeds.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag

from . import SUITE
from .aead import NONCE_PREFIX_VIEW, OpeningKey
from .cbor import enc
from .clock import Clock
from .envelope import KIND_INIT, MessageError, ViewHeader, control, parse_data
from .secret import SecretBytes
from .tesla import ChainVerifier, DisclosureStatus, Schedule, TeslaParams, mac_key, media_tag


@dataclass(frozen=True)
class VerifierLimits:
    max_wait_ns: int = 500_000_000
    max_pending_per_channel: int = 8
    max_pending_bytes: int = 32 * 1024 * 1024
    max_consecutive_failures: int = 3
    boot_freshness_ns: int = 2_000_000_000
    init_request_interval_ns: int = 1_000_000_000
    dedup_window: int = 4096


class Stage(str, enum.Enum):
    HEADER = "HEADER"
    SAFETY = "SAFETY"
    DUPLICATE = "DUPLICATE"
    LIMIT = "LIMIT"
    CHAIN = "CHAIN"
    HMAC = "HMAC"
    AEAD = "AEAD"
    ORDER = "ORDER"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True)
class Delivered:
    camera_id: bytes
    stream_id: bytes
    seq: int
    kind: int
    fragment: bytes
    capture_ms: int
    send_ns: int
    t_rx: int
    verified_ns: int
    q: int
    i: int
    pts_us: int
    duration_us: int


@dataclass(frozen=True)
class Rejected:
    camera_id: bytes | None
    stage: Stage
    reason: str


@dataclass(frozen=True)
class ResyncRequired:
    reason: str


@dataclass(frozen=True)
class ChainAlert:
    e: bytes
    i: int


@dataclass(frozen=True)
class InitRequest:
    camera_id: bytes


class BootError(ValueError):
    pass


@dataclass(frozen=True)
class BootCandidate:
    version: int
    g: int
    view_key: SecretBytes
    e: bytes
    T0: int
    A0: bytes
    u: int
    a_u: bytes
    q_floor: int
    issued_ns: int
    r: bytes


@dataclass
class _Pending:
    digest: bytes
    header: ViewHeader
    H: list
    ciphertext: bytes
    tau: bytes
    t_rx: int
    size: int


@dataclass
class ChannelState:
    camera_id: bytes
    stream_id: bytes | None = None
    last_q: int = -1
    last_seq: int = -1
    consecutive_failures: int = 0
    pending: int = 0
    last_ok_ns: int = 0
    last_init_request_ns: int = 0
    stats: Counter = field(default_factory=Counter)
    last_result: dict = field(default_factory=lambda: {"chain": "-", "hmac": "-", "aead": "-"})


class ViewVerifier:
    def __init__(self, S: bytes, M: bytes, params: TeslaParams, clock: Clock,
                 limits: VerifierLimits = VerifierLimits()) -> None:
        self.S = S
        self.M = M
        self.params = params
        self.clock = clock
        self.limits = limits
        self.g: int | None = None
        self.version = 0
        self.q_floor = 0
        self.paused = False
        self._view_key: OpeningKey | None = None
        self.chains: dict[bytes, ChainVerifier] = {}
        self.channels: dict[bytes, ChannelState] = {}
        self.allowed: set[bytes] = set()
        self._pending: list[_Pending] = []
        self._pending_bytes = 0
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self.stats: Counter = Counter()

    # ------------------------------------------------------------------ BOOT
    def check_boot(self, fields: list, r_expected: bytes, min_version: int) -> BootCandidate:
        (_v, suite, S, M, r, version, g, k_view, e, T0, delta, d, L, A0, u, a_u, q_floor, issued_ns) = fields
        now = self.clock.monotonic_ns()
        if suite != SUITE:
            raise BootError("unsupported suite")
        if S != self.S or M != self.M:
            raise BootError("BOOT not bound to this NVR/Manager")
        if not hmac.compare_digest(r, r_expected):
            raise BootError("nonce r mismatch")
        if version < min_version:
            raise BootError("grant version older than approval")
        if (delta, d, L) != (self.params.delta_ns, self.params.d, self.params.L):
            raise BootError("TESLA parameters differ from pinned configuration")
        if not issued_ns <= now <= issued_ns + self.limits.boot_freshness_ns:
            raise BootError("BOOT outside freshness window")
        schedule = Schedule(T0, self.params)
        if not 0 <= u <= schedule.disclosable_upper(issued_ns):
            raise BootError("checkpoint index not yet disclosable")
        if self.g is not None and g < self.g:
            raise BootError("view key generation rollback")
        existing = self.chains.get(e)
        if existing is not None and (existing.schedule.T0 != T0 or existing.anchor != A0):
            raise BootError("conflicting chain generation")
        return BootCandidate(version, g, SecretBytes(k_view), e, T0, A0, u, a_u, q_floor, issued_ns, r)

    def verify_boot_chain(self, candidate: BootCandidate) -> bool:
        """F_e^u(a_u) == A0 (or consistency with an already verified checkpoint). CPU heavy."""
        existing = self.chains.get(candidate.e)
        if existing is not None:
            return existing.consistent_with(candidate.u, candidate.a_u)
        probe = ChainVerifier(self.S, candidate.e, Schedule(candidate.T0, self.params), candidate.A0)
        return probe.anchor_matches(candidate.u, candidate.a_u)

    def install_boot(self, candidate: BootCandidate) -> bytes:
        if self.g != candidate.g:
            self._drop_pending(Stage.LIMIT, "view key changed")
            for channel in self.channels.values():
                channel.stream_id = None
                channel.last_q = -1
                channel.last_seq = -1
            self.g = candidate.g
            self._view_key = OpeningKey(candidate.view_key, NONCE_PREFIX_VIEW)
            self.q_floor = candidate.q_floor
        else:
            self.q_floor = max(self.q_floor, candidate.q_floor)
        chain = self.chains.get(candidate.e)
        if chain is None:
            self.chains[candidate.e] = ChainVerifier(self.S, candidate.e, Schedule(candidate.T0, self.params),
                                                     candidate.A0, candidate.u, candidate.a_u)
        elif candidate.u > chain.u:
            chain.u, chain.a_u = candidate.u, candidate.a_u
        self.version = max(self.version, candidate.version)
        self.paused = False
        self._prune_chains(keep=candidate.e)
        return control("KEY_ACK", self.S, self.M, candidate.g, candidate.e, candidate.version, candidate.r)

    def _prune_chains(self, keep: bytes) -> None:
        now = self.clock.monotonic_ns()
        for e in list(self.chains):
            chain = self.chains[e]
            finished = chain.u >= self.params.L or now > chain.schedule.disclosure_time(self.params.L) + \
                self.limits.max_wait_ns
            if e != keep and (chain.halted or finished):
                del self.chains[e]

    def set_channels(self, entries: list) -> None:
        self.allowed = {entry[0] for entry in entries}
        for camera_id in self.allowed:
            self.channels.setdefault(camera_id, ChannelState(camera_id))
        for camera_id in list(self.channels):
            if camera_id not in self.allowed:
                self.reset_channel(camera_id)
                del self.channels[camera_id]

    # ------------------------------------------------------------------ DATA
    def on_data(self, fields: list, raw: bytes, t_rx: int) -> list:
        self.stats["received"] += 1
        try:
            header, H, ciphertext, tau = parse_data(fields)
        except MessageError as exc:
            self.stats["header_fail"] += 1
            return [Rejected(None, Stage.HEADER, str(exc))]
        channel = self.channels.get(header.C)
        problem = self._header_problem(header, t_rx)
        if problem is not None:
            self._count(channel, "header_fail")
            return [Rejected(header.C, Stage.HEADER, problem)]
        chain = self.chains[header.e]
        if not t_rx + self.params.safety_margin_ns < chain.schedule.disclosure_time(header.i):
            self._count(channel, "safety_fail")
            return [Rejected(header.C, Stage.SAFETY, "arrived after disclosure deadline")]
        if chain.u >= header.i:
            self._count(channel, "safety_fail")
            return [Rejected(header.C, Stage.SAFETY, "key for interval already disclosed")]
        digest = hashlib.sha256(raw).digest()
        if digest in self._seen:
            self._count(channel, "duplicate")
            return [Rejected(header.C, Stage.DUPLICATE, "duplicate envelope")]
        self._seen[digest] = None
        if len(self._seen) > self.limits.dedup_window:
            self._seen.popitem(last=False)
        events: list = []
        if channel.pending >= self.limits.max_pending_per_channel:
            events.append(self._evict(lambda p: p.header.C == header.C, "channel wait queue full"))
        entry = _Pending(digest, header, H, ciphertext, tau, t_rx, len(raw))
        self._pending.append(entry)
        self._pending_bytes += entry.size
        channel.pending += 1
        channel.last_result["chain"] = "WAIT"
        while self._pending_bytes > self.limits.max_pending_bytes and len(self._pending) > 1:
            events.append(self._evict(lambda p: True, "manager wait memory limit"))
        return [event for event in events if event is not None]

    def _header_problem(self, header: ViewHeader, t_rx: int) -> str | None:
        if self.g is None or self._view_key is None:
            return "no view key"
        if self.paused:
            return "publishing paused"
        if header.S != self.S:
            return "wrong NVR"
        if header.C not in self.allowed or header.C not in self.channels:
            return "unknown channel"
        if header.g != self.g:
            return "inactive view key generation"
        chain = self.chains.get(header.e)
        if chain is None or chain.halted:
            return "inactive chain generation"
        if header.q < self.q_floor:
            return "q below qFloor"
        if not chain.schedule.in_range(header.i):
            return "interval out of range"
        start = chain.schedule.start(header.i)
        if not start <= header.send_ns < start + self.params.delta_ns:
            return "sendNs outside interval"
        if header.send_ns > t_rx:
            return "sendNs after receipt"
        return None

    def _evict(self, predicate, reason: str) -> Rejected | None:
        for index, entry in enumerate(self._pending):
            if predicate(entry):
                del self._pending[index]
                self._pending_bytes -= entry.size
                channel = self.channels.get(entry.header.C)
                if channel is not None:
                    channel.pending -= 1
                self._count(channel, "dropped")
                return Rejected(entry.header.C, Stage.LIMIT, reason)
        return None

    # ------------------------------------------------------------------ DISCLOSE
    def on_disclose(self, fields: list, t_rx: int) -> list:
        _v, S, e, k, a_k = fields
        if S != self.S:
            self.stats["chain_fail"] += 1
            return [Rejected(None, Stage.CHAIN, "disclosure from wrong NVR")]
        chain = self.chains.get(e)
        if chain is None:
            return []
        result = chain.accept(k, a_k, t_rx)
        status = result.status
        if status is DisclosureStatus.STALE:
            return []
        if status in (DisclosureStatus.INVALID, DisclosureStatus.OUT_OF_RANGE):
            self.stats["chain_fail"] += 1
            for channel in self.channels.values():
                channel.last_result["chain"] = "FAIL"
            return [Rejected(None, Stage.CHAIN, "disclosed value failed chain check")]
        if status is DisclosureStatus.GAP:
            self.stats["resync_gap"] += 1
            self._drop_pending(Stage.CHAIN, "disclosure gap", generation=e)
            return [ResyncRequired("disclosure gap larger than 32 intervals")]
        if status is DisclosureStatus.EARLY:
            self.stats["early_disclosure"] += 1
            self._drop_pending(Stage.CHAIN, "early disclosure", generation=e)
            return [ChainAlert(e, k), ResyncRequired("valid key observed before its disclosure time")]
        self.stats["disclosures"] += 1
        return self._release(chain, result.recovered)

    def _release(self, chain: ChainVerifier, recovered: dict[int, bytes]) -> list:
        ready = [p for p in self._pending if p.header.e == chain.e and p.header.i in recovered]
        if not ready:
            return []
        ready_ids = {id(p) for p in ready}
        self._pending = [p for p in self._pending if id(p) not in ready_ids]
        ready.sort(key=lambda p: p.header.q)
        kmacs: dict[int, bytes] = {}
        events: list = []
        for entry in ready:
            self._pending_bytes -= entry.size
            header = entry.header
            channel = self.channels.get(header.C)
            if channel is None:
                continue
            channel.pending -= 1
            channel.last_result["chain"] = "OK"
            now = self.clock.monotonic_ns()
            if now - entry.t_rx > self.limits.max_wait_ns:
                events += self._failure(channel, Stage.EXPIRED, "waited longer than 500ms")
                continue
            kmac = kmacs.get(header.i)
            if kmac is None:
                kmac = kmacs[header.i] = mac_key(self.S, header.e, header.i, recovered[header.i])
            if not hmac.compare_digest(media_tag(kmac, entry.H, entry.ciphertext), entry.tau):
                channel.last_result["hmac"] = "FAIL"
                events += self._failure(channel, Stage.HMAC, "TESLA HMAC mismatch")
                continue
            channel.last_result["hmac"] = "OK"
            if header.g != self.g or self._view_key is None:
                events.append(Rejected(header.C, Stage.ORDER, "view key changed while waiting"))
                continue
            try:
                fragment = self._view_key.open(header.q, entry.ciphertext, enc(entry.H))
            except InvalidTag:
                channel.last_result["aead"] = "FAIL"
                events += self._failure(channel, Stage.AEAD, "AES-GCM tag mismatch")
                continue
            channel.last_result["aead"] = "OK"
            events += self._commit(channel, header, fragment, entry.t_rx)
        return events

    def _commit(self, channel: ChannelState, header: ViewHeader, fragment: bytes, t_rx: int) -> list:
        chain = self.chains.get(header.e)
        if chain is None or chain.halted or self.paused:
            return [Rejected(header.C, Stage.ORDER, "generation no longer active")]
        if header.q <= channel.last_q:
            self._count(channel, "order_drop")
            return [Rejected(header.C, Stage.ORDER, "q did not increase")]
        if header.kind == KIND_INIT:
            channel.stream_id = header.stream_id
            channel.last_seq = header.seq
        else:
            if channel.stream_id != header.stream_id:
                self._count(channel, "order_drop")
                events: list = [Rejected(header.C, Stage.ORDER, "media without matching init")]
                now = self.clock.monotonic_ns()
                if now - channel.last_init_request_ns >= self.limits.init_request_interval_ns:
                    channel.last_init_request_ns = now
                    events.append(InitRequest(header.C))
                return events
            if header.seq <= channel.last_seq:
                self._count(channel, "order_drop")
                return [Rejected(header.C, Stage.ORDER, "media seq did not increase")]
            channel.last_seq = header.seq
        channel.last_q = header.q
        channel.consecutive_failures = 0
        now = self.clock.monotonic_ns()
        channel.last_ok_ns = now
        self._count(channel, "delivered")
        return [Delivered(header.C, header.stream_id, header.seq, header.kind, fragment, header.capture_ms,
                          header.send_ns, t_rx, now, header.q, header.i, header.pts_us, header.duration_us)]

    def _failure(self, channel: ChannelState, stage: Stage, reason: str) -> list:
        self._count(channel, f"{stage.value.lower()}_fail")
        channel.consecutive_failures += 1
        events: list = [Rejected(channel.camera_id, stage, reason)]
        if channel.consecutive_failures >= self.limits.max_consecutive_failures:
            channel.consecutive_failures = 0
            events.append(ResyncRequired(f"{self.limits.max_consecutive_failures} consecutive failures"))
        return events

    def _count(self, channel: ChannelState | None, key: str) -> None:
        self.stats[key] += 1
        if channel is not None:
            channel.stats[key] += 1

    # ------------------------------------------------------------------ maintenance
    def expire(self) -> list:
        now = self.clock.monotonic_ns()
        events: list = []
        keep: list[_Pending] = []
        for entry in self._pending:
            if now - entry.t_rx > self.limits.max_wait_ns:
                self._pending_bytes -= entry.size
                channel = self.channels.get(entry.header.C)
                if channel is not None:
                    channel.pending -= 1
                    events += self._failure(channel, Stage.EXPIRED, "no disclosure within 500ms")
            else:
                keep.append(entry)
        self._pending = keep
        return events

    def _drop_pending(self, stage: Stage, reason: str, generation: bytes | None = None,
                      camera_id: bytes | None = None) -> int:
        keep: list[_Pending] = []
        dropped = 0
        for entry in self._pending:
            if (generation is None or entry.header.e == generation) and \
                    (camera_id is None or entry.header.C == camera_id):
                self._pending_bytes -= entry.size
                channel = self.channels.get(entry.header.C)
                if channel is not None:
                    channel.pending -= 1
                    channel.stats["dropped"] += 1
                dropped += 1
            else:
                keep.append(entry)
        self._pending = keep
        self.stats["dropped"] += dropped
        return dropped

    def reset_channel(self, camera_id: bytes) -> None:
        self._drop_pending(Stage.ORDER, "channel reset", camera_id=camera_id)
        channel = self.channels.get(camera_id)
        if channel is not None:
            channel.stream_id = None
            channel.last_seq = -1

    def pause(self) -> None:
        self.paused = True
        self._drop_pending(Stage.ORDER, "paused")
        for channel in self.channels.values():
            channel.stream_id = None
            channel.last_seq = -1

    def discard_all(self) -> None:
        """Revocation / lease expiry: forget keys and every unverified item."""
        self._drop_pending(Stage.ORDER, "discarded")
        self.g = None
        self._view_key = None
        self.chains.clear()
        for channel in self.channels.values():
            channel.stream_id = None
            channel.last_seq = -1
            channel.last_q = -1

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    @property
    def pending_bytes(self) -> int:
        return self._pending_bytes
