"""Manager side of P3/P4 over WSS /v1/view (mTLS, NVR identity pinned).

HELLO(r) -> BOOT (checked, anchor verified off-loop) -> KEY_ACK. Every DATA/DISCLOSE gets its
arrival time t_rx the moment the whole WebSocket message has been received, before parsing.
Nothing reaches the relay unless the verifier delivered it.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections import Counter

import aiohttp

from nvrproto import PROTOCOL_VERSION, SUITE, ids
from nvrproto.cbor import MAX_MESSAGE_BYTES
from nvrproto.clock import Clock, SleepWatchdog
from nvrproto.envelope import MessageError, control, parse
from nvrproto.tesla import TeslaParams
from nvrproto.tlsclient import TlsClient
from nvrproto.verifier import BootError, ChainAlert, Delivered, InitRequest, Rejected, ResyncRequired, ViewVerifier

from .relay import Relay

log = logging.getLogger("manager.link")

EXPIRE_EVERY_S = 0.05
WATCHDOG_EVERY_S = 1.0
RESYNC_MIN_INTERVAL_NS = 500_000_000


class ViewLink:
    def __init__(self, client: TlsClient, nvr_url: str, nvr_id: str, manager_id: str, params: TeslaParams,
                 clock: Clock, min_version: int, relay: Relay) -> None:
        self.client = client
        self.url = nvr_url.rstrip("/") + "/v1/view"
        self.S = ids.to_bytes(nvr_id)
        self.M = ids.to_bytes(manager_id)
        self.clock = clock
        self.min_version = min_version
        self.relay = relay
        self.verifier = ViewVerifier(self.S, self.M, params, clock)
        self.state = "CONNECTING"
        self.error: str | None = None
        self.close_code: int | None = None
        self.ever_ready = False
        self.anchor_verified = False
        self.boots = 0
        self.resyncs = 0
        self.rejections: Counter = Counter()
        self.watchdog = SleepWatchdog()
        self.ws: aiohttp.ClientWebSocketResponse | None = None
        self._r: bytes | None = None
        self._last_hello_ns = 0
        self._out: asyncio.Queue[bytes] = asyncio.Queue()
        self._tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------------ lifecycle
    async def run(self) -> None:
        """Runs until the NVR closes the connection or `close()` is called."""
        self.ws = await self.client.ws_connect(self.url, heartbeat=10, max_msg_size=MAX_MESSAGE_BYTES + 1024)
        self.state = "BOOTING"
        workers = [asyncio.create_task(self._writer()), asyncio.create_task(self._housekeeping())]
        self.hello(force=True)
        try:
            async for message in self.ws:
                t_rx = self.clock.monotonic_ns()
                if message.type == aiohttp.WSMsgType.BINARY:
                    self.on_message(message.data, t_rx)
        finally:
            for task in [*workers, *self._tasks]:
                task.cancel()
            await asyncio.gather(*workers, *self._tasks, return_exceptions=True)
            self.close_code = self.ws.close_code
            self.verifier.discard_all()
            self.relay.reset_all()
            self.state = "DISCONNECTED"

    async def close(self) -> None:
        if self.ws is not None and not self.ws.closed:
            await self.ws.close()

    def _send(self, raw: bytes) -> None:
        self._out.put_nowait(raw)

    async def _writer(self) -> None:
        while True:
            raw = await self._out.get()
            try:
                await self.ws.send_bytes(raw)
            except (ConnectionError, RuntimeError):
                return

    def _spawn(self, coro) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def hello(self, force: bool = False) -> None:
        """(Re)synchronises: a fresh 32-byte nonce r for every BOOT request."""
        now = self.clock.monotonic_ns()
        if not force and now - self._last_hello_ns < RESYNC_MIN_INTERVAL_NS:
            return
        self._last_hello_ns = now
        self._r = os.urandom(32)
        self.resyncs += 1
        self._send(control("HELLO", PROTOCOL_VERSION, SUITE, self.S, self.M, self._r))

    # ------------------------------------------------------------------ messages
    def on_message(self, raw: bytes, t_rx: int) -> None:
        try:
            name, fields = parse(raw)
        except MessageError:
            self.verifier.stats["header_fail"] += 1
            return
        if name == "DATA":
            self._handle(self.verifier.on_data(fields, raw, t_rx))
        elif name == "DISCLOSE":
            self._handle(self.verifier.on_disclose(fields, t_rx))
        elif name == "BOOT":
            if fields[4] == self._r:
                self._spawn(self._on_boot(fields))
        elif name == "CHANNELS":
            _v, S, _version, entries = fields
            if S == self.S:
                self.verifier.set_channels(entries)
                self.relay.set_channels([ids.to_str(entry[0]) for entry in entries])
        elif name == "CHANNEL_RESET":
            _v, S, camera, _stream = fields
            if S == self.S:
                self.verifier.reset_channel(camera)
                self.relay.reset(ids.to_str(camera))
        elif name == "REKEY":
            _v, S, M, reason = fields
            if S == self.S and M == self.M:
                log.info("NVR requested rekey (%s)", reason)
                if reason != "CHAIN_NEXT":
                    self.state = "BOOTING"
                self.hello(force=True)
        elif name == "PAUSE":
            _v, S, reason = fields
            if S == self.S:
                self.verifier.discard_all()
                self.relay.reset_all()
                self.state = "PAUSED"
                self.error = reason
        elif name == "ERROR":
            self.error = fields[1]

    async def _on_boot(self, fields: list) -> None:
        r = self._r
        try:
            candidate = self.verifier.check_boot(fields, r, self.min_version)
        except BootError as exc:
            self.error = f"BOOT_REJECTED: {exc}"
            log.warning("BOOT rejected: %s", exc)
            await self.close()
            return
        if not await asyncio.to_thread(self.verifier.verify_boot_chain, candidate):
            self.error = "BOOT_REJECTED: chain checkpoint does not lead to the anchor"
            log.warning(self.error)
            await self.close()
            return
        if candidate.r != self._r:
            return
        self._send(self.verifier.install_boot(candidate))
        self.anchor_verified = True
        self.boots += 1
        self.ever_ready = True
        self.state = "READY"
        self.error = None

    def _handle(self, events: list) -> None:
        for event in events:
            if isinstance(event, Delivered):
                self.relay.deliver(event)
            elif isinstance(event, Rejected):
                self.rejections[event.stage.value] += 1
            elif isinstance(event, ResyncRequired):
                log.info("resynchronising: %s", event.reason)
                self.hello()
            elif isinstance(event, ChainAlert):
                log.warning("chain %s value %d seen before its disclosure time", ids.short(event.e), event.i)
                self._send(control("CHAIN_ALERT", PROTOCOL_VERSION, self.S, self.M, event.e, event.i))
            elif isinstance(event, InitRequest):
                self._send(control("INIT_REQ", PROTOCOL_VERSION, self.S, self.M, event.camera_id))

    async def _housekeeping(self) -> None:
        elapsed = 0.0
        while True:
            await asyncio.sleep(EXPIRE_EVERY_S)
            self._handle(self.verifier.expire())
            elapsed += EXPIRE_EVERY_S
            if elapsed >= WATCHDOG_EVERY_S:
                elapsed = 0.0
                if self.watchdog.check():
                    log.warning("clock discontinuity (sleep/wake): discarding unverified data and resynchronising")
                    self.verifier.discard_all()
                    self.relay.reset_all()
                    self.hello(force=True)

    # ------------------------------------------------------------------ status
    def current_chain(self):
        """The newest chain generation whose intervals cover now (a reset leaves the old one in range)."""
        now = self.clock.monotonic_ns()
        active = [c for c in self.verifier.chains.values()
                  if not c.halted and c.schedule.T0 <= now < c.schedule.end_ns]
        return max(active, key=lambda c: c.schedule.T0) if active else None

    def boot_status(self) -> dict:
        verifier = self.verifier
        chain = self.current_chain()
        return {"g": verifier.g, "e": ids.to_str(chain.e) if chain else None,
                "checkpoint": chain.u if chain else None, "keyReceived": verifier.g is not None,
                "anchorVerified": self.anchor_verified, "version": verifier.version, "boots": self.boots,
                "resyncs": self.resyncs, "qFloor": verifier.q_floor}
