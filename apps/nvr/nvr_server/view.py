"""NVR view hub: P3 bootstrap, P4 sealing and TESLA disclosure, P5 rekeying (WSS /v1/view, mTLS).

Each P2-verified fragment is sealed once (K_view[g], global q, current interval i, tag with Kmac_i)
and the same envelope is copied to every Manager session that acknowledged g and chain e.
Chain values leave the NVR only through `HashChain.disclose`: the DISCLOSE timer and the BOOT
checkpoint (last value actually disclosed). Data past its D_i deadline is never sent.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import time
from collections import deque
from typing import TYPE_CHECKING, Coroutine

import aiohttp
from aiohttp import web

from nvrproto import PROTOCOL_VERSION, SUITE, ids
from nvrproto.aead import KeyExhaustedError
from nvrproto.clock import SleepWatchdog
from nvrproto.envelope import MessageError, control, parse
from nvrproto.errors import ApiError
from nvrproto.metrics import Samples
from nvrproto.pki import CertIdentity
from nvrproto.publisher import ChainExhausted, Envelope, PublisherCore
from nvrproto.tesla import HashChain, TeslaParams
from nvrproto.timeutil import utc_now
from nvrproto.tlsctx import peer_identity
from nvrproto.webutil import json_response

from .channels import Channel, VerifiedSegment

if TYPE_CHECKING:
    from .server import NvrServer

log = logging.getLogger("nvr.view")

CLOSE_UNAUTHORIZED = 4403
CLOSE_CONFLICT = 4409
CLOSE_PROTOCOL = 4422
REKEY_ACK_TIMEOUT_S = 3.0
DATA_QUEUE_LIMIT = 48
MAX_MANAGER_MESSAGE = 4096
ROLLOVER_LEAD_NS = 10 * 1_000_000_000
MAINTENANCE_S = 0.25
IDLE_WAIT_S = 1.0
INIT_REQUEST_INTERVAL_NS = 1_000_000_000
CHAIN_ALERT_INTERVAL_NS = 5 * 1_000_000_000

HELLO_WAIT = "HELLO_WAIT"
BOOT_SENT = "BOOT_SENT"
READY = "READY"
REKEYING = "REKEYING"
PAUSED = "PAUSED"


class ViewSession:
    """One Manager connection: a priority control queue and a bounded data queue."""

    def __init__(self, hub: "ViewHub", ws: web.WebSocketResponse, identity: CertIdentity) -> None:
        self.hub = hub
        self.ws = ws
        self.identity = identity
        self.manager_id = identity.principal_id
        self.M = ids.to_bytes(self.manager_id)
        self.state = HELLO_WAIT
        self.r: bytes | None = None
        self.boot: tuple[int, bytes, int] | None = None
        self.acked_g: int | None = None
        self.acked_chains: set[bytes] = set()
        self.want_next_chain = False
        self.acked = asyncio.Event()
        self.sent = 0
        self.dropped_late = 0
        self.dropped_queue = 0
        self.write_ms = Samples()
        self.connected_ms = hub.clock.wall_ms()
        self._control: deque[bytes] = deque()
        self._data: deque[Envelope] = deque()
        self._wake = asyncio.Event()
        self._init_requests: dict[bytes, int] = {}

    def eligible(self, g: int, e: bytes) -> bool:
        return self.state != PAUSED and self.acked_g == g and e in self.acked_chains

    def send_control(self, raw: bytes) -> None:
        self._control.append(raw)
        self._wake.set()

    def send_data(self, envelope: Envelope) -> None:
        if len(self._data) >= DATA_QUEUE_LIMIT:
            self._data.popleft()
            self.dropped_queue += 1
        self._data.append(envelope)
        self._wake.set()

    def clear_data(self) -> None:
        self.dropped_queue += len(self._data)
        self._data.clear()

    def q_floor(self, g: int, q_next: int) -> int:
        """Lowest counter this Manager may still receive under g (queued data sealed before the BOOT)."""
        return min((envelope.q for envelope in self._data if envelope.g == g), default=q_next)

    def allow_init_request(self, camera: bytes, now_ns: int) -> bool:
        if now_ns - self._init_requests.get(camera, 0) < INIT_REQUEST_INTERVAL_NS:
            return False
        self._init_requests[camera] = now_ns
        return True

    async def writer(self) -> None:
        margin = self.hub.params.safety_margin_ns
        try:
            while not self.ws.closed:
                await self._wake.wait()
                self._wake.clear()
                while self._control or self._data:
                    if self._control:
                        raw = self._control.popleft()
                    else:
                        envelope = self._data.popleft()
                        if self.hub.clock.monotonic_ns() + margin >= envelope.deadline_ns:
                            self.dropped_late += 1
                            continue
                        raw = envelope.data
                    started = time.perf_counter()
                    await self.ws.send_bytes(raw)
                    self.write_ms.add((time.perf_counter() - started) * 1000)
                    self.sent += 1
        except (ConnectionError, RuntimeError):
            pass

    async def close(self, code: int, reason: str) -> None:
        if not self.ws.closed:
            await self.ws.close(code=code, message=reason.encode()[:120])
        self.acked.set()

    def public(self) -> dict:
        return {"managerId": self.manager_id, "state": self.state, "g": self.acked_g,
                "chains": sorted(ids.short(e) for e in self.acked_chains), "sent": self.sent,
                "droppedLate": self.dropped_late, "droppedQueue": self.dropped_queue,
                "writeMs": self.write_ms.summary(), "connectedMs": self.connected_ms}


class ViewHub:
    def __init__(self, server: "NvrServer") -> None:
        self.server = server
        config = server.config
        self.params = TeslaParams(config.delta_ns, config.disclosure_delay, config.chain_length)
        self.S = ids.to_bytes(config.nvr_id)
        self.clock = server.clock
        self.publisher: PublisherCore | None = None
        self.sessions: dict[str, ViewSession] = {}
        self.keyed_members: set[str] = set()
        self.paused_reason: str | None = None
        self.rekey_auth_version = 0
        self.rekeys = 0
        self.rekey_ms = Samples()
        self.disclose_late_ms = Samples()
        self.watchdog = SleepWatchdog()
        self.last_alert_ns = 0
        self._last_chain: HashChain | None = None
        self._preparing_next = False
        self._rekey_lock = asyncio.Lock()
        self._reset_lock = asyncio.Lock()
        self._disclose_wake = asyncio.Event()
        self._tasks: list[asyncio.Task] = []
        self._background: set[asyncio.Task] = set()

    # ------------------------------------------------------------------ wiring
    def install(self) -> None:
        server = self.server
        server.start_hooks.append(self.start)
        server.stop_hooks.append(self.stop)
        server.grant_hooks.append(self.on_grant_event)
        server.mtls_routes.append(lambda app: app.router.add_get("/v1/view", self.handle_view))
        server.ui_routes.append(lambda app: app.router.add_post("/rekey", self.handle_rekey))
        server.status_providers["viewKeyGeneration"] = lambda: self.publisher.g if self.publisher else None
        server.status_providers["chain"] = self.chain_status
        server.status_providers["managers"] = self.managers_status
        server.status_providers["publishing"] = self.publishing_status
        server.channels.hooks.append(self.on_segment)
        server.channels.reset_hooks.append(self.on_channel_reset)
        server.authz.listeners.append(self.on_authz_change)

    async def start(self) -> None:
        """New chain, new T0 and a never-reused view key generation g on every NVR start (P5)."""
        g = int(self.server.get_state("view_key_generation") or "0") + 1
        chain = await self._new_chain("START")
        self.publisher = PublisherCore(self.S, self.params, self.clock, g)
        self.publisher.install_chain(chain, self.clock.monotonic_ns())
        self._last_chain = chain
        self._persist_generation()
        self.keyed_members = self.server.authz.active_managers()
        self.rekey_auth_version = self.server.authz.version
        self._tasks += [asyncio.create_task(self._disclosure_loop()), asyncio.create_task(self._maintenance_loop())]
        log.info("view publishing started: g=%d, chain %s, L=%d", g, ids.short(chain.e), self.params.L)

    async def stop(self) -> None:
        for task in [*self._tasks, *self._background]:
            task.cancel()
        await asyncio.gather(*self._tasks, *self._background, return_exceptions=True)
        for session in list(self.sessions.values()):
            await session.close(1001, "NVR shutting down")
        if self.publisher is not None:
            self.publisher.destroy()

    def _schedule(self, coro: Coroutine) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _new_chain(self, reason: str) -> HashChain:
        """Precomputes a chain generation off the event loop (L SHA-256 steps)."""
        chain = await asyncio.to_thread(HashChain.generate, self.S, self.params)
        self.server.db.execute("INSERT INTO chain_generations (e, created_at, reason) VALUES (?, ?, ?)",
                               (ids.to_str(chain.e), utc_now(), reason))
        return chain

    def _persist_generation(self) -> None:
        self.server.set_state("view_key_generation", str(self.publisher.g))

    def _publishing_allowed(self) -> bool:
        return self.paused_reason is None and self.server.authz.lease_valid()

    # ------------------------------------------------------------------ Manager connection
    async def handle_view(self, request: web.Request) -> web.StreamResponse:
        identity = peer_identity(request.transport.get_extra_info("ssl_object") if request.transport else None)
        authz = self.server.authz
        if not authz.manager_allowed(identity):
            await self.server.sync_now()
            if not authz.manager_allowed(identity):
                raise ApiError(403, "FORBIDDEN", "Manager has no active grant for this NVR")
        if self.publisher is None:
            raise ApiError(503, "NOT_READY", "view publishing is starting", retryable=True)
        ws = web.WebSocketResponse(max_msg_size=MAX_MANAGER_MESSAGE, heartbeat=10)
        await ws.prepare(request)
        previous = self.sessions.get(identity.principal_id)
        if previous is not None:
            await previous.close(CLOSE_CONFLICT, "replaced by a new connection")
        session = ViewSession(self, ws, identity)
        self.sessions[session.manager_id] = session
        writer = asyncio.create_task(session.writer())
        try:
            async for message in ws:
                if message.type != aiohttp.WSMsgType.BINARY:
                    await session.close(CLOSE_PROTOCOL, "binary CBOR messages only")
                    break
                await self.on_message(session, message.data)
        finally:
            writer.cancel()
            await asyncio.gather(writer, return_exceptions=True)
            if self.sessions.get(session.manager_id) is session:
                del self.sessions[session.manager_id]
            session.acked.set()
        return ws

    async def on_message(self, session: ViewSession, raw: bytes) -> None:
        try:
            name, fields = parse(raw)
        except MessageError as exc:
            await session.close(CLOSE_PROTOCOL, f"malformed message: {exc}")
            return
        if name == "HELLO":
            await self.on_hello(session, fields)
        elif name == "KEY_ACK":
            await self.on_key_ack(session, fields)
        elif name == "INIT_REQ":
            await self.on_init_request(session, fields)
        elif name == "CHAIN_ALERT":
            await self.on_chain_alert(session, fields)
        elif name == "ERROR":
            log.info("Manager %s reported %s", ids.short(session.M), fields[1])
        else:
            await session.close(CLOSE_PROTOCOL, f"{name} is not a view message")

    async def _check_binding(self, session: ViewSession, S: bytes, M: bytes) -> bool:
        if S != self.S or M != session.M:
            await session.close(CLOSE_PROTOCOL, "message not bound to this NVR and Manager")
            return False
        return True

    async def on_hello(self, session: ViewSession, fields: list) -> None:
        _v, suite, S, M, r = fields
        if suite != SUITE or not await self._check_binding(session, S, M):
            return
        if not self._publishing_allowed():
            session.state = PAUSED
            session.send_control(self._pause_message())
            return
        if session.manager_id not in self.keyed_members:
            # A newly approved Manager never receives a key that protected video sent before its approval.
            await self.rekey("MEMBER_JOIN", exclude=session)
            if session.ws.closed:
                return
        version = self.server.authz.grant_version(session.manager_id)
        if version is None:
            await session.close(CLOSE_UNAUTHORIZED, "no active grant")
            return
        publisher = self.publisher
        try:
            chain = publisher.next_chain if session.want_next_chain and publisher.next_chain is not None \
                else publisher.current_chain(self.clock.monotonic_ns())
        except ChainExhausted:
            self._schedule(self.reset_generation("CHAIN_EXHAUSTED"))
            return
        raw = publisher.boot(session.M, r, version, chain=chain, q_floor=session.q_floor(publisher.g, publisher.q_next))
        session.r = r
        session.boot = (publisher.g, chain.e, version)
        if session.state != READY or session.acked_g != publisher.g:
            session.state = BOOT_SENT
        session.send_control(raw)

    async def on_key_ack(self, session: ViewSession, fields: list) -> None:
        S, M, g, e, version, r = fields
        if not await self._check_binding(session, S, M):
            return
        if session.r is None or session.boot is None or not hmac.compare_digest(r, session.r) or \
                (g, e, version) != session.boot:
            await session.close(CLOSE_PROTOCOL, "KEY_ACK does not match the BOOT sent")
            return
        publisher = self.publisher
        current = publisher.chain
        upcoming = publisher.next_chain
        if g != publisher.g or e not in {c.e for c in (current, upcoming) if c is not None}:
            return
        if session.acked_g != g:
            session.acked_g = g
            session.acked_chains = set()
        session.acked_chains.add(e)
        session.state = READY
        session.acked.set()
        if upcoming is not None and e == upcoming.e:
            session.want_next_chain = False
        if current is not None and e == current.e:
            session.send_control(self._channels_message())
            self._send_latest_inits(session)
        if upcoming is not None and upcoming.e not in session.acked_chains:
            session.want_next_chain = True
            session.send_control(control("REKEY", PROTOCOL_VERSION, self.S, session.M, "CHAIN_NEXT"))

    async def on_init_request(self, session: ViewSession, fields: list) -> None:
        _v, S, M, camera = fields
        if not await self._check_binding(session, S, M):
            return
        channel = self.server.channels.channels.get(ids.to_str(camera))
        if channel is None or channel.init is None or channel.init.stream_id != channel.stream_id:
            return
        if session.allow_init_request(camera, self.clock.monotonic_ns()):
            envelope = self._seal(channel.init)
            if envelope is not None and session.eligible(envelope.g, envelope.e):
                session.send_data(envelope)

    async def on_chain_alert(self, session: ViewSession, fields: list) -> None:
        _v, S, M, e, i = fields
        if not await self._check_binding(session, S, M):
            return
        publisher = self.publisher
        known = {c.e for c in (publisher.chain, publisher.next_chain) if c is not None}
        now = self.clock.monotonic_ns()
        if e not in known or now - self.last_alert_ns < CHAIN_ALERT_INTERVAL_NS:
            return
        self.last_alert_ns = now
        log.warning("Manager %s observed chain %s value %d before its disclosure time; new generation",
                    ids.short(session.M), ids.short(e), i)
        self._schedule(self.reset_generation("EARLY_DISCLOSURE"))

    # ------------------------------------------------------------------ publishing (P4)
    def _seal(self, segment: VerifiedSegment) -> Envelope | None:
        try:
            return self.publisher.seal(ids.to_bytes(segment.camera_id), segment.stream_id, segment.seq, segment.kind,
                                       segment.capture_ms, segment.pts_us, segment.duration_us, segment.data)
        except ChainExhausted:
            self._schedule(self.reset_generation("CHAIN_EXHAUSTED"))
        except KeyExhaustedError:
            self._schedule(self.rekey("KEY_LIFETIME"))
        return None

    def on_segment(self, _channel: Channel, segment: VerifiedSegment) -> None:
        publisher = self.publisher
        if publisher is None or not self._publishing_allowed():
            return
        if publisher.view_key.needs_rotation(self.clock.monotonic_ns()):
            self._schedule(self.rekey("KEY_LIFETIME"))
            return
        targets = [s for s in self.sessions.values() if s.state != PAUSED and s.acked_g == publisher.g]
        if not targets:
            return
        envelope = self._seal(segment)
        if envelope is None:
            return
        for session in targets:
            if session.eligible(envelope.g, envelope.e):
                session.send_data(envelope)

    def _send_latest_inits(self, session: ViewSession) -> None:
        """After KEY_ACK: the latest init of each channel, resealed with a new q in the current interval."""
        for camera_id in sorted(self._assigned_cameras()):
            channel = self.server.channels.channels.get(camera_id)
            if channel is None or channel.init is None or channel.init.stream_id != channel.stream_id:
                continue
            envelope = self._seal(channel.init)
            if envelope is not None and session.eligible(envelope.g, envelope.e):
                session.send_data(envelope)

    def _assigned_cameras(self) -> set[str]:
        snapshot = self.server.authz.snapshot
        return set(snapshot.cameras) if snapshot else set()

    def _channels_message(self) -> bytes:
        entries = []
        for camera_id in sorted(self._assigned_cameras())[:64]:
            channel = self.server.channels.channels.get(camera_id)
            stream = channel.stream_id if channel is not None and channel.stream_id else b""
            entries.append([ids.to_bytes(camera_id), stream])
        return control("CHANNELS", PROTOCOL_VERSION, self.S, self.server.authz.version, entries)

    def _broadcast_channels(self) -> None:
        message = self._channels_message()
        for session in self.sessions.values():
            if session.state == READY:
                session.send_control(message)

    def on_channel_reset(self, channel: Channel, continuation: bool = False) -> None:
        """Camera reconnect / input change: CHANNEL_RESET then the updated channel list (P5).

        A loop continuation only updates the list: the new init switches the stream at the Manager in q order,
        after the previous stream's last fragments are verified.
        """
        if self.publisher is None:
            return
        camera = ids.to_bytes(channel.camera_id)
        reset = control("CHANNEL_RESET", PROTOCOL_VERSION, self.S, camera, channel.stream_id) \
            if channel.stream_id and not continuation else None
        listing = self._channels_message()
        for session in self.sessions.values():
            if session.state == READY:
                if reset is not None:
                    session.send_control(reset)
                session.send_control(listing)

    def _pause_message(self) -> bytes:
        return control("PAUSE", PROTOCOL_VERSION, self.S, self.paused_reason or "LEASE_EXPIRED")

    def _pause(self, reason: str) -> None:
        """Lease expired: stop DATA and new keys; Managers discard g and their unverified queues."""
        self.paused_reason = reason
        message = self._pause_message()
        for session in self.sessions.values():
            session.clear_data()
            if session.state != HELLO_WAIT:
                session.state = PAUSED
                session.send_control(message)
        log.warning("view publishing paused: %s", reason)

    # ------------------------------------------------------------------ disclosure timer (P4 4.2)
    async def _disclosure_loop(self) -> None:
        while True:
            publisher = self.publisher
            now = self.clock.monotonic_ns()
            next_ns = publisher.next_disclosure_ns() if publisher else None
            if next_ns is None or next_ns > now:
                self._disclose_wake.clear()
                timeout = IDLE_WAIT_S if next_ns is None else (next_ns - now) / 1e9
                try:
                    await asyncio.wait_for(self._disclose_wake.wait(), timeout)
                except asyncio.TimeoutError:
                    pass
                continue
            for chain, i, value in publisher.due_disclosures(now):
                self.disclose_late_ms.add((now - chain.schedule.disclosure_time(i)) / 1e6)
                message = publisher.disclose_message(chain, i, value)
                for session in self.sessions.values():
                    if session.state not in (HELLO_WAIT, PAUSED):
                        session.send_control(message)

    # ------------------------------------------------------------------ rekeying (P5)
    async def rekey(self, reason: str, needed_version: int | None = None, exclude: ViewSession | None = None) -> None:
        """g+1 with a new K_view for the current members only; REKEY -> HELLO -> BOOT -> KEY_ACK within 3s."""
        async with self._rekey_lock:
            publisher = self.publisher
            authz = self.server.authz
            if publisher is None or (needed_version is not None and self.rekey_auth_version >= needed_version):
                return
            started = time.monotonic()
            self.rekey_auth_version = authz.version
            members = authz.active_managers()
            for session in list(self.sessions.values()):
                session.clear_data()
                if not authz.manager_allowed(session.identity):
                    await session.close(CLOSE_UNAUTHORIZED, "access revoked")
            publisher.rotate_view_key(publisher.g + 1)
            self._persist_generation()
            self.keyed_members = members
            self.rekeys += 1
            waiting = []
            if self._publishing_allowed():
                for session in list(self.sessions.values()):
                    if session is exclude or session.ws.closed or session.state == HELLO_WAIT:
                        continue
                    session.state = REKEYING
                    session.acked.clear()
                    session.send_control(control("REKEY", PROTOCOL_VERSION, self.S, session.M, reason[:64]))
                    waiting.append(session)
            if waiting:
                waiters = [asyncio.create_task(session.acked.wait()) for session in waiting]
                await asyncio.wait(waiters, timeout=REKEY_ACK_TIMEOUT_S)
                for waiter in waiters:
                    waiter.cancel()
                for session in waiting:
                    if session.acked_g != publisher.g:
                        await session.close(CLOSE_CONFLICT, "new view key not acknowledged within 3s")
            self.rekey_ms.add((time.monotonic() - started) * 1000)
            log.info("view key generation g=%d (%s): %d member(s), %d session(s) rekeyed", publisher.g, reason,
                     len(members), len(waiting))

    async def on_grant_event(self, event: dict) -> None:
        """Grant added or revoked: rotate before Security is told the change is applied."""
        status = (event.get("payload") or {}).get("status", "CHANGED")
        await self.rekey(f"GRANT_{status}", needed_version=event["version"])

    def on_authz_change(self, previous, snapshot) -> None:
        authz = self.server.authz
        for session in list(self.sessions.values()):
            if not authz.manager_allowed(session.identity):
                self._schedule(session.close(CLOSE_UNAUTHORIZED, "access revoked"))
        if self.publisher is None:
            return
        if previous is None or previous.cameras != snapshot.cameras:
            self._broadcast_channels()
        if self.keyed_members - authz.active_managers():
            self._schedule(self.rekey("MEMBERSHIP", needed_version=authz.version))

    async def reset_generation(self, reason: str) -> None:
        """Restart, early disclosure, sleep: drop queues, new e/T0/A0 and a new view key generation."""
        if self._reset_lock.locked():
            return
        async with self._reset_lock:
            chain = await self._new_chain(reason)
            self.publisher.install_chain(chain, self.clock.monotonic_ns())
            self._last_chain = chain
            for session in self.sessions.values():
                session.acked_chains.clear()
                session.want_next_chain = False
                session.clear_data()
            self.watchdog = SleepWatchdog()
            self._disclose_wake.set()
            log.warning("chain generation reset (%s): new chain %s", reason, ids.short(chain.e))
            await self.rekey(reason)

    # ------------------------------------------------------------------ maintenance
    async def _maintenance_loop(self) -> None:
        while True:
            await asyncio.sleep(MAINTENANCE_S)
            try:
                await self._maintain()
            except Exception:
                log.exception("view maintenance failed")

    async def _maintain(self) -> None:
        publisher = self.publisher
        now = self.clock.monotonic_ns()
        if self.watchdog.check():
            await self.reset_generation("CLOCK_DISCONTINUITY")
            return
        lease = self.server.authz.lease_valid()
        if not lease and self.paused_reason is None:
            self._pause("LEASE_EXPIRED")
        elif lease and self.paused_reason == "LEASE_EXPIRED":
            self.paused_reason = None
            await self.rekey("LEASE_RESTORED")
        if publisher.view_key.needs_rotation(now):
            await self.rekey("KEY_LIFETIME")
        chain = publisher.current_chain(now)
        if chain is not self._last_chain:
            self._on_chain_switch(chain)
        if not chain.schedule.in_range(chain.schedule.interval(now)) and publisher.next_chain is None:
            await self.reset_generation("CHAIN_EXHAUSTED")
            return
        if publisher.next_chain is None and not self._preparing_next and \
                chain.schedule.end_ns - now <= ROLLOVER_LEAD_NS:
            await self._prepare_next_chain(chain)

    async def _prepare_next_chain(self, chain: HashChain) -> None:
        """Next generation starts at T0+LΔ; its BOOT reaches every Manager well before (≥5 s) the switch."""
        self._preparing_next = True
        try:
            upcoming = await self._new_chain("ROLLOVER")
        finally:
            self._preparing_next = False
        publisher = self.publisher
        if publisher.chain is not chain or publisher.next_chain is not None:
            upcoming.destroy()
            return
        publisher.stage_next_chain(upcoming)
        self._disclose_wake.set()
        for session in self.sessions.values():
            if session.state == READY and session.acked_g == publisher.g:
                session.want_next_chain = True
                session.send_control(control("REKEY", PROTOCOL_VERSION, self.S, session.M, "CHAIN_NEXT"))
        log.info("next chain %s staged for T0=%d", ids.short(upcoming.e), upcoming.schedule.T0)

    def _on_chain_switch(self, chain: HashChain) -> None:
        self._last_chain = chain
        for session in list(self.sessions.values()):
            if session.state in (READY, BOOT_SENT) and chain.e not in session.acked_chains:
                self._schedule(session.close(CLOSE_CONFLICT, "not ready for the new chain generation"))
        log.info("chain generation switched to %s", ids.short(chain.e))

    # ------------------------------------------------------------------ status and operator API
    def chain_status(self) -> dict | None:
        publisher = self.publisher
        if publisher is None or publisher.chain is None:
            return None
        now = self.clock.monotonic_ns()
        chain = publisher.chain
        interval = chain.schedule.interval(now)
        return {"generation": ids.to_str(chain.e), "interval": interval,
                "remaining": max(0, self.params.L - interval), "lastDisclosed": chain.last_disclosed,
                "deltaMs": self.params.delta_ns / 1e6, "d": self.params.d, "L": self.params.L,
                "endsInMs": max(0, (chain.schedule.end_ns - now) // 1_000_000),
                "next": ids.to_str(publisher.next_chain.e) if publisher.next_chain else None}

    def managers_status(self) -> dict:
        sessions = list(self.sessions.values())
        return {"connected": len(sessions), "ready": sum(1 for s in sessions if s.state == READY),
                "active": len(self.server.authz.active_managers()), "sessions": [s.public() for s in sessions]}

    def publishing_status(self) -> dict:
        publisher = self.publisher
        paused = self.paused_reason or (None if self.server.authz.lease_valid() else "LEASE_EXPIRED")
        return {"paused": paused, "sealed": publisher.sealed if publisher else 0,
                "resealed": publisher.resealed if publisher else 0, "rekeys": self.rekeys,
                "rekeyMs": self.rekey_ms.summary(), "disclosureLateMs": self.disclose_late_ms.summary()}

    async def handle_rekey(self, _request: web.Request) -> web.Response:
        if self.publisher is None:
            raise ApiError(409, "NOT_READY", "view publishing has not started")
        self._schedule(self.rekey("OPERATOR"))
        return json_response({"accepted": True, "viewKeyGeneration": self.publisher.g + 1}, 202)
