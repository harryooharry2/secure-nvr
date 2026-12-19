"""Camera side of P2 over WSS /v1/ingest (mTLS, NVR identity pinned).

STREAM_OPEN -> UPKEY -> UPKEY_ACK, then `[U, AES-256-GCM(K_up, 0x00000001||seq, fragment, enc(U))]`.
K_up exists only in this process's memory; a new stream (connect, loop, input change) gets a
new streamID and key from the NVR. Keys are rotated with REKEY_UP before 1 hour / 2^20 uses.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Callable

import aiohttp

from nvrproto import PROTOCOL_VERSION, ids
from nvrproto.aead import NONCE_PREFIX_UP, SealingKey
from nvrproto.clock import Clock
from nvrproto.envelope import KIND_INIT, MessageError, UpHeader, control, parse, seal_up
from nvrproto.fmp4 import Segment
from nvrproto.secret import SecretBytes
from nvrproto.tlsclient import TlsClient

KEY_TIMEOUT_S = 5.0


class LinkClosed(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class IngestLink:
    def __init__(self, client: TlsClient, nvr_url: str, nvr_id: str, camera_id: str, clock: Clock) -> None:
        self.client = client
        self.url = nvr_url.rstrip("/") + "/v1/ingest"
        self.S = ids.to_bytes(nvr_id)
        self.C = ids.to_bytes(camera_id)
        self.clock = clock
        self.ws: aiohttp.ClientWebSocketResponse | None = None
        self.stream_id: bytes | None = None
        self.u: bytes | None = None
        self.seq = 0
        self.last_ack_seq = -1
        self.last_ack_ms: int | None = None
        self.sent = 0
        self.error: str | None = None
        self._key: SealingKey | None = None
        self.on_ack: Callable[[int], None] | None = None
        self._key_waiter: asyncio.Future | None = None
        self._reader: asyncio.Task | None = None
        self._acked = asyncio.Event()

    async def connect(self) -> None:
        self.ws = await self.client.ws_connect(self.url, heartbeat=10, max_msg_size=1 << 20)
        self._reader = asyncio.create_task(self._read())

    @property
    def closed(self) -> bool:
        return self.ws is None or self.ws.closed

    async def _read(self) -> None:
        assert self.ws is not None
        try:
            async for message in self.ws:
                if message.type != aiohttp.WSMsgType.BINARY:
                    continue
                try:
                    name, fields = parse(message.data)
                except MessageError:
                    continue
                if name == "UPKEY" and fields[1] == self.S and fields[2] == self.C:
                    if self._key_waiter is not None and not self._key_waiter.done():
                        self._key_waiter.set_result(fields)
                elif name == "UPACK" and fields[3] == self.stream_id:
                    self.last_ack_seq = max(self.last_ack_seq, fields[4])
                    self.last_ack_ms = self.clock.wall_ms()
                    self._acked.set()
                    if self.on_ack is not None:
                        self.on_ack(fields[4])
                elif name == "ERROR":
                    self.error = fields[1]
        finally:
            if self._key_waiter is not None and not self._key_waiter.done():
                self._key_waiter.set_exception(LinkClosed("NVR_CLOSED", "NVR closed the connection"))

    async def _send(self, data: bytes) -> None:
        if self.closed:
            raise LinkClosed(self.error or "NVR_CLOSED", "ingest connection closed")
        try:
            await self.ws.send_bytes(data)
        except (ConnectionError, RuntimeError) as exc:
            raise LinkClosed(self.error or "NVR_CLOSED", "ingest connection closed") from exc

    async def _await_key(self, expected_stream: bytes | None) -> None:
        self._key_waiter = asyncio.get_running_loop().create_future()
        try:
            fields = await asyncio.wait_for(self._key_waiter, KEY_TIMEOUT_S)
        except asyncio.TimeoutError as exc:
            raise LinkClosed("KEY_TIMEOUT", "NVR did not issue an ingest key") from exc
        stream_id, u, key = fields[3], fields[4], fields[5]
        if expected_stream is not None and stream_id != expected_stream:
            raise LinkClosed("PROTOCOL", "UPKEY for a different stream")
        self._key = SealingKey(SecretBytes(key), NONCE_PREFIX_UP, time.monotonic_ns())
        del key
        self.stream_id, self.u = stream_id, u
        await self._send(control("UPKEY_ACK", PROTOCOL_VERSION, self.S, self.C, stream_id, u))

    async def open_stream(self) -> bytes:
        """Requests a new stream; returns the NVR-assigned streamID once the key is installed."""
        self.stream_id = None
        self.seq = 0
        self.last_ack_seq = -1
        self._acked.clear()
        await self._send(control("STREAM_OPEN", PROTOCOL_VERSION, self.S, self.C, uuid.uuid4().bytes))
        await self._await_key(None)
        return self.stream_id

    async def rekey(self) -> None:
        await self._send(control("REKEY_UP", PROTOCOL_VERSION, self.S, self.C, self.stream_id))
        await self._await_key(self.stream_id)

    async def send_segment(self, segment: Segment, capture_ms: int) -> int:
        if self._key is None or self.stream_id is None:
            raise LinkClosed("NO_STREAM", "no open stream")
        if self._key.needs_rotation(time.monotonic_ns()):
            await self.rekey()
        seq = self.seq
        if segment.kind == KIND_INIT and seq != 0:
            raise LinkClosed("PROTOCOL", "init must start a stream")
        header = UpHeader(self.S, self.C, self.stream_id, self.u, seq, segment.kind, capture_ms,
                          segment.pts_us, segment.duration_us)
        sealed = seal_up(self._key, header, segment.data)
        # Reserved before awaiting: a send cancelled by a pause must never leave this seq (nonce) reusable.
        self.seq += 1
        await self._send(sealed)
        self.sent += 1
        return seq

    @property
    def last_seq(self) -> int:
        return self.seq - 1

    async def wait_ack(self, seq: int, timeout_s: float) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while self.last_ack_seq < seq:
            remaining = deadline - loop.time()
            if remaining <= 0 or self.closed:
                return False
            self._acked.clear()
            try:
                await asyncio.wait_for(self._acked.wait(), remaining)
            except asyncio.TimeoutError:
                return False
        return True

    async def close_stream(self, reason: str) -> None:
        if self.stream_id is not None and not self.closed:
            await self._send(control("STREAM_CLOSE", PROTOCOL_VERSION, self.S, self.C, self.stream_id, reason[:64]))
        self.stream_id = None
        self._key = None

    async def report(self, input_type: str, send_state: str) -> None:
        if not self.closed:
            await self._send(control("STATUS", PROTOCOL_VERSION, self.S, self.C, input_type, send_state))

    def key_id(self) -> str | None:
        return ids.short(self.u) if self.u else None

    async def close(self) -> None:
        self._key = None
        if self.ws is not None and not self.ws.closed:
            await self.ws.close()
        if self._reader is not None:
            self._reader.cancel()
            await asyncio.gather(self._reader, return_exceptions=True)
