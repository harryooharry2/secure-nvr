"""NVR-side P4 sealing core: view key generation g, global counter q, TESLA chains.

Pure logic with an injected clock; the NVR server wraps it with sockets and timers.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import PROTOCOL_VERSION, SUITE
from .aead import NONCE_PREFIX_VIEW, SealingKey, random_key
from .clock import Clock
from .envelope import ViewHeader, control, seal_view
from .secret import SecretBytes
from .tesla import HashChain, TeslaParams


class ChainExhausted(RuntimeError):
    pass


@dataclass(frozen=True)
class Envelope:
    data: bytes
    camera_id: bytes
    kind: int
    g: int
    e: bytes
    i: int
    q: int
    send_ns: int
    deadline_ns: int


class PublisherCore:
    def __init__(self, S: bytes, params: TeslaParams, clock: Clock, g: int) -> None:
        self.S = S
        self.params = params
        self.clock = clock
        self.g = g
        self._view_secret: SecretBytes = random_key()
        self.view_key = SealingKey(self._view_secret, NONCE_PREFIX_VIEW, clock.monotonic_ns())
        self.q_next = 0
        self.chain: HashChain | None = None
        self.next_chain: HashChain | None = None
        self.retiring: list[HashChain] = []
        self.sealed = 0
        self.resealed = 0

    # ------------------------------------------------------------ keys
    def rotate_view_key(self, new_g: int) -> None:
        if new_g <= self.g:
            raise ValueError("view key generation must increase")
        self.g = new_g
        self._view_secret = random_key()
        self.view_key = SealingKey(self._view_secret, NONCE_PREFIX_VIEW, self.clock.monotonic_ns())
        self.q_next = 0

    def install_chain(self, chain: HashChain, T0: int) -> None:
        chain.activate(T0)
        if self.chain is not None:
            self.chain.destroy()
        for old in self.retiring:
            old.destroy()
        self.retiring = []
        if self.next_chain is not None:
            self.next_chain.destroy()
            self.next_chain = None
        self.chain = chain

    def stage_next_chain(self, chain: HashChain) -> None:
        if self.chain is None or self.chain.schedule is None:
            raise RuntimeError("no active chain")
        chain.activate(self.chain.schedule.end_ns)
        self.next_chain = chain

    def current_chain(self, now_ns: int) -> HashChain:
        if self.chain is None or self.chain.schedule is None:
            raise ChainExhausted("no active chain")
        if self.next_chain is not None and now_ns >= self.next_chain.schedule.T0:
            self.retiring.append(self.chain)
            self.chain = self.next_chain
            self.next_chain = None
        return self.chain

    # ------------------------------------------------------------ sealing
    def seal(self, camera_id: bytes, stream_id: bytes, seq: int, kind: int, capture_ms: int,
             pts_us: int, duration_us: int, fragment: bytes) -> Envelope:
        while True:
            now = self.clock.monotonic_ns()
            chain = self.current_chain(now)
            i = chain.schedule.interval(now)
            if not chain.schedule.in_range(i):
                raise ChainExhausted("chain has no interval for the current time")
            q = self.q_next
            self.q_next += 1
            header = ViewHeader(self.S, camera_id, stream_id, self.g, chain.e, i, q, seq, kind, capture_ms, now,
                                pts_us, duration_us)
            data = seal_view(self.view_key, chain.mac_key(i), header, fragment)
            self.sealed += 1
            if chain.schedule.interval(self.clock.monotonic_ns()) == i:
                return Envelope(data, camera_id, kind, self.g, chain.e, i, q, now,
                                chain.schedule.disclosure_time(i))
            self.resealed += 1

    # ------------------------------------------------------------ BOOT / disclosure
    def boot(self, M: bytes, r: bytes, version: int, chain: HashChain | None = None,
             q_floor: int | None = None) -> bytes:
        """BOOT for one Manager. `q_floor` may be lowered to the oldest envelope still queued for it."""
        now = self.clock.monotonic_ns()
        chain = chain or self.current_chain(now)
        u, a_u = chain.checkpoint(now)
        q_floor = self.q_next if q_floor is None else q_floor
        if not 0 <= q_floor <= self.q_next:
            raise ValueError("qFloor must not exceed the next unused counter")
        return control("BOOT", PROTOCOL_VERSION, SUITE, self.S, M, r, version, self.g, self._view_secret.reveal(),
                       chain.e, chain.schedule.T0, self.params.delta_ns, self.params.d, self.params.L,
                       chain.anchor, u, a_u, q_floor, now)

    def _chains(self) -> list[HashChain]:
        chains = list(self.retiring)
        if self.chain is not None:
            chains.append(self.chain)
        if self.next_chain is not None:
            chains.append(self.next_chain)
        return chains

    def due_disclosures(self, now_ns: int) -> list[tuple[HashChain, int, bytes]]:
        due = []
        for chain in self._chains():
            j = chain.schedule.disclosable_upper(now_ns)
            if j > chain.last_disclosed:
                value = chain.disclose(j, now_ns)
                chain.last_disclosed = j
                due.append((chain, j, value))
        finished = [c for c in self.retiring if c.last_disclosed >= c.params.L]
        for chain in finished:
            self.retiring.remove(chain)
            chain.destroy()
        return due

    def next_disclosure_ns(self) -> int | None:
        times = [c.schedule.disclosure_time(c.last_disclosed + 1) for c in self._chains()
                 if c.last_disclosed < c.params.L]
        return min(times) if times else None

    def disclose_message(self, chain: HashChain, i: int, value: bytes) -> bytes:
        return control("DISCLOSE", PROTOCOL_VERSION, self.S, chain.e, i, value)

    def destroy(self) -> None:
        """Zeroes every chain held by this publisher (shutdown)."""
        for chain in self._chains():
            chain.destroy()
        self.chain = None
        self.next_chain = None
        self.retiring = []
