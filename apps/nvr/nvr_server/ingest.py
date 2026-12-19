"""P2 ingest session for one camera connection (WSS /v1/ingest, mTLS).

STREAM_OPEN -> UPKEY (fresh streamID, u, K_up per stream) -> UPKEY_ACK -> sealed fragments.
Every fragment goes through IngestStream (S, C = mTLS identity, stream, key, order, time,
GCM tag) and must be a well-formed fMP4 segment before it reaches the channel. Rejected
fragments are counted and never forwarded.
"""

from __future__ import annotations

import logging
import time
import uuid

import aiohttp
from aiohttp import web

from nvrproto import PROTOCOL_VERSION, ids
from nvrproto.aead import MAX_KEY_AGE_NS, MAX_KEY_USES, random_key
from nvrproto.clock import Clock
from nvrproto.envelope import KIND_INIT, MessageError, control, parse
from nvrproto.fmp4 import Fmp4Error, TrackInfo, parse_init, parse_media_timing
from nvrproto.ingest import IngestReject, IngestStream
from nvrproto.pki import CertIdentity

from .channels import Channel, ChannelRegistry, VerifiedSegment

log = logging.getLogger("nvr.ingest")

MAX_CONSECUTIVE_REJECTS = 30
KEY_GRACE_NS = 60 * 1_000_000_000
CLOSE_UNAUTHORIZED = 4403
CLOSE_PROTOCOL = 4422
CLOSE_REPLACED = 4409
CLOSE_RECONNECT = 4000


class IngestSession:
    def __init__(self, ws: web.WebSocketResponse, identity: CertIdentity, nvr_id: str, channel: Channel,
                 registry: ChannelRegistry, clock: Clock) -> None:
        self.ws = ws
        self.identity = identity
        self.S = ids.to_bytes(nvr_id)
        self.C = ids.to_bytes(identity.principal_id)
        self.channel = channel
        self.registry = registry
        self.clock = clock
        self.stream: IngestStream | None = None
        self.track: TrackInfo | None = None
        self.consecutive_rejects = 0
        self._key_meta: dict[bytes, list[int]] = {}
        self._looping = False

    @property
    def camera_id(self) -> str:
        return self.identity.principal_id

    async def send(self, name: str, *fields) -> None:
        await self.ws.send_bytes(control(name, PROTOCOL_VERSION, *fields))

    async def close(self, code: int, reason: str) -> None:
        if not self.ws.closed:
            try:
                await self.send("ERROR", reason[:32].upper().replace(" ", "_"), reason)
            except (ConnectionError, RuntimeError):
                pass
            await self.ws.close(code=code, message=reason.encode()[:120])

    async def run(self) -> None:
        self.channel.connected = True
        try:
            async for message in self.ws:
                if message.type == aiohttp.WSMsgType.BINARY:
                    await self.on_message(message.data)
                elif message.type == aiohttp.WSMsgType.TEXT:
                    await self.close(CLOSE_PROTOCOL, "binary messages only")
                if self.consecutive_rejects > MAX_CONSECUTIVE_REJECTS:
                    await self.close(CLOSE_PROTOCOL, "too many rejected fragments")
                if self.ws.closed:
                    break
        finally:
            self.channel.connected = False
            if self.stream is not None:
                self.registry.reset(self.channel, None)

    def _reject(self, stage: str, reason: str) -> None:
        self.consecutive_rejects += 1
        if stage == "TAG":
            self.channel.tag_failures += 1
        else:
            self.channel.rejects += 1
        log.warning("camera %s fragment rejected at %s: %s", ids.short(self.C), stage, reason)

    async def on_message(self, raw: bytes) -> None:
        try:
            name, fields = parse(raw)
        except MessageError as exc:
            self._reject("FORMAT", str(exc))
            return
        if name == "UP":
            await self.on_fragment(fields)
            return
        if name in ("STREAM_OPEN", "UPKEY_ACK", "REKEY_UP", "STREAM_CLOSE", "STATUS"):
            if fields[1] != self.S or fields[2] != self.C:
                self._reject("HEADER", f"{name} for another NVR or camera")
                return
        if name == "STREAM_OPEN":
            await self.open_stream()
        elif name == "UPKEY_ACK":
            stream_id, u = fields[3], fields[4]
            if self.stream is None or stream_id != self.stream.stream_id:
                self._reject("HEADER", "UPKEY_ACK for an inactive stream")
                return
            try:
                self.stream.activate_key(u)
            except IngestReject as exc:
                self._reject(exc.stage, exc.reason)
                return
            self.channel.key_id = u
        elif name == "REKEY_UP":
            if self.stream is None or fields[3] != self.stream.stream_id:
                self._reject("HEADER", "REKEY_UP for an inactive stream")
                return
            await self.issue_key()
        elif name == "STREAM_CLOSE":
            if self.stream is not None and fields[3] == self.stream.stream_id:
                self.stream.closed = True
                self.stream = None
                self._looping = fields[4] == "LOOP"
                self.registry.reset(self.channel, None, continuation=self._looping)
        elif name == "STATUS":
            self.channel.input_type, self.channel.send_state = fields[3], fields[4]
        elif name == "ERROR":
            log.info("camera %s reported %s", ids.short(self.C), fields[1])
        else:
            self._reject("FORMAT", f"{name} is not an ingest message")

    async def open_stream(self) -> None:
        """A new stream (connect, loop, input change) gets a new streamID and K_up."""
        continuation = self.stream is None and self._looping
        self._looping = False
        if self.stream is not None:
            self.stream.closed = True
        stream_id = uuid.uuid4().bytes
        self.stream = IngestStream(self.S, self.C, stream_id, self.clock)
        self.track = None
        self._key_meta.clear()
        self.registry.reset(self.channel, stream_id, continuation=continuation)
        await self.issue_key()

    async def issue_key(self) -> None:
        assert self.stream is not None
        u = uuid.uuid4().bytes
        key = random_key()
        self.stream.offer_key(u, key)
        self._key_meta[u] = [time.monotonic_ns(), 0]
        await self.send("UPKEY", self.S, self.C, self.stream.stream_id, u, key.reveal(), self.clock.wall_ms())
        del key

    async def on_fragment(self, fields: list) -> None:
        if self.stream is None:
            self._reject("STREAM", "no open stream")
            return
        u = fields[0][6] if isinstance(fields[0], list) and len(fields[0]) == 12 else None
        meta = self._key_meta.get(u) if isinstance(u, bytes) else None
        if meta is not None and (meta[1] >= MAX_KEY_USES or
                                 time.monotonic_ns() - meta[0] > MAX_KEY_AGE_NS + KEY_GRACE_NS):
            self._reject("KEY", "ingest key exceeded its usage limit")
            return
        try:
            verified = self.stream.verify(fields)
        except IngestReject as exc:
            self._reject(exc.stage, exc.reason)
            return
        self._key_meta[verified.header.u][1] += 1
        header, fragment = verified.header, verified.fragment
        try:
            if header.kind == KIND_INIT:
                self.track = parse_init(fragment)
                samples = 0
            else:
                if self.track is None:
                    raise Fmp4Error("media without a parsed init")
                samples = parse_media_timing(fragment, self.track)[2]
        except (Fmp4Error, IndexError, ValueError) as exc:
            self._reject("MEDIA", f"authenticated fragment is not valid fMP4: {exc}")
            return
        self.consecutive_rejects = 0
        verified_ms = self.clock.wall_ms()
        segment = VerifiedSegment(self.camera_id, header.stream_id, header.seq, header.kind, header.capture_ms,
                                  header.pts_us, header.duration_us, fragment, verified_ms, samples)
        self.registry.publish(self.channel, segment, self.track.codec if self.track else None)
        await self.send("UPACK", self.S, self.C, header.stream_id, header.seq, verified_ms)
