"""Per-camera channel state: P2-verified fragments, statistics and NVR live viewers.

Only fragments that passed P2 verification enter a channel. Viewers get bounded queues
(at most 3 media fragments); a slow viewer drops old fragments and resumes at the latest
init, so it never blocks ingest or other viewers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from nvrproto import ids
from nvrproto.envelope import KIND_INIT
from nvrproto.metrics import RateWindow

STATS_WINDOW_S = 5.0
OFFLINE_AFTER_MS = 15_000
# A camera holding its stream (paused, ended, dashboard closed) keeps its link and STATUS heartbeat.
HELD_SEND_STATES = ("PAUSED", "ENDED", "DISCONNECTED")


@dataclass(frozen=True)
class VerifiedSegment:
    camera_id: str
    stream_id: bytes
    seq: int
    kind: int
    capture_ms: int
    pts_us: int
    duration_us: int
    data: bytes
    verified_ms: int
    samples: int = 0


@dataclass
class Channel:
    camera_id: str
    connected: bool = False
    stream_id: bytes | None = None
    key_id: bytes | None = None
    init: VerifiedSegment | None = None
    codec: str | None = None
    input_type: str | None = None
    send_state: str | None = None
    received: int = 0
    dropped: int = 0
    tag_failures: int = 0
    rejects: int = 0
    last_rx_ms: int | None = None
    rate: RateWindow = field(default_factory=lambda: RateWindow(STATS_WINDOW_S))
    subscribers: set = field(default_factory=set)

    def on_segment(self, segment: VerifiedSegment, codec: str | None) -> None:
        self.received += 1
        self.last_rx_ms = segment.verified_ms
        if segment.kind != KIND_INIT:
            self.rate.add(segment.samples, len(segment.data))
        if segment.kind == KIND_INIT:
            self.init = segment
            self.codec = codec
        for subscriber in list(self.subscribers):
            before = subscriber.dropped
            subscriber.offer(segment, self.init)
            self.dropped += subscriber.dropped - before

    def reset_stream(self, stream_id: bytes | None, key_id: bytes | None = None) -> None:
        self.stream_id = stream_id
        self.key_id = key_id
        self.init = None
        self.codec = None

    def rates(self) -> tuple[float, int]:
        return self.rate.values()

    def reset_counters(self) -> None:
        self.received = self.dropped = self.tag_failures = self.rejects = 0
        self.rate = RateWindow(STATS_WINDOW_S)

    def online(self, now_ms: int) -> bool:
        if not self.connected:
            return False
        if self.send_state in HELD_SEND_STATES:
            return True
        return self.last_rx_ms is not None and now_ms - self.last_rx_ms < OFFLINE_AFTER_MS

    def public(self, now_ms: int) -> dict:
        fps, bitrate = self.rates()
        return {"cameraId": self.camera_id, "streamId": ids.to_str(self.stream_id) if self.stream_id else None,
                "keyId": ids.short(self.key_id) if self.key_id else None, "connected": self.connected,
                "online": self.online(now_ms), "inputType": self.input_type, "sendState": self.send_state,
                "lastRxMs": self.last_rx_ms, "fps": fps, "bitrateBps": bitrate, "received": self.received,
                "dropped": self.dropped, "tagFailures": self.tag_failures, "rejects": self.rejects,
                "codec": self.codec, "viewers": len(self.subscribers)}

    def report(self, now_ms: int) -> dict:
        fps, bitrate = self.rates()
        return {"cameraId": self.camera_id, "connection": "CONNECTED" if self.online(now_ms) else "OFFLINE",
                "inputType": self.input_type, "fps": fps, "bitrateBps": bitrate, "lastRxMs": self.last_rx_ms,
                "errors": self.tag_failures + self.rejects}


class ChannelRegistry:
    def __init__(self) -> None:
        self.channels: dict[str, Channel] = {}
        self.hooks: list[Callable[[Channel, VerifiedSegment], None]] = []
        self.reset_hooks: list[Callable[[Channel, bool], None]] = []

    def get(self, camera_id: str) -> Channel:
        channel = self.channels.get(camera_id)
        if channel is None:
            channel = self.channels[camera_id] = Channel(camera_id)
        return channel

    def publish(self, channel: Channel, segment: VerifiedSegment, codec: str | None) -> None:
        channel.on_segment(segment, codec)
        for hook in self.hooks:
            hook(channel, segment)

    def reset(self, channel: Channel, stream_id: bytes | None, key_id: bytes | None = None,
              continuation: bool = False) -> None:
        """`continuation`: the same source looped into a new stream, so fragments of the previous stream that are
        still queued or awaiting disclosure stay valid; input changes, stops and reconnects discard them."""
        channel.reset_stream(stream_id, key_id)
        if not continuation:
            for subscriber in channel.subscribers:
                subscriber.clear()
        for hook in self.reset_hooks:
            hook(channel, continuation)

    def drop(self, camera_id: str) -> None:
        channel = self.channels.pop(camera_id, None)
        if channel is not None:
            for subscriber in channel.subscribers:
                subscriber.close()
