"""Local relay of verified fMP4 to the Manager dashboard (memory only, never written to disk).

Only `Delivered` results of the verifier (TESLA chain + HMAC + AES-GCM + order checks) enter a
channel; each must also parse as fMP4 before a browser sees it.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from nvrproto import ids
from nvrproto.clock import Clock
from nvrproto.envelope import KIND_INIT
from nvrproto.fmp4 import Fmp4Error, TrackInfo, parse_init, parse_media_timing
from nvrproto.livequeue import LiveQueue
from nvrproto.metrics import RateWindow, Samples
from nvrproto.verifier import Delivered


@dataclass(frozen=True)
class RelayItem:
    kind: int
    stream_id: bytes
    seq: int
    capture_ms: int
    pts_us: int
    duration_us: int
    data: bytes
    verified_ms: int
    auth_ms: float
    send_auth_ms: float
    q: int
    frames: int = 0


class RelayChannel:
    def __init__(self, camera_id: str) -> None:
        self.camera_id = camera_id
        self.init: RelayItem | None = None
        self.track: TrackInfo | None = None
        self.subscribers: set[LiveQueue] = set()
        self.rate = RateWindow()
        self.display_ms = Samples()
        self.auth_ms = Samples()
        self.send_auth_ms = Samples()
        self.delivered = 0
        self.invalid_media = 0
        self.queue_dropped = 0
        self.last_ok_ms: int | None = None

    def reset_counters(self) -> None:
        self.rate = RateWindow()
        self.display_ms, self.auth_ms, self.send_auth_ms = Samples(), Samples(), Samples()
        self.delivered = self.invalid_media = self.queue_dropped = 0

    def publish(self, item: RelayItem) -> None:
        try:
            if item.kind == KIND_INIT:
                self.track = parse_init(item.data)
                self.init = item
                frames = 0
            else:
                if self.track is None:
                    return
                frames = parse_media_timing(item.data, self.track)[2]
        except (Fmp4Error, IndexError, ValueError):
            self.invalid_media += 1
            return
        self.delivered += 1
        self.last_ok_ms = item.verified_ms
        self.auth_ms.add(item.auth_ms)
        self.send_auth_ms.add(item.send_auth_ms)
        if item.kind != KIND_INIT:
            self.rate.add(frames, len(item.data))
            item = replace(item, frames=frames)
        for subscriber in list(self.subscribers):
            before = subscriber.dropped
            subscriber.offer(item, self.init)
            self.queue_dropped += subscriber.dropped - before

    @property
    def codec(self) -> str | None:
        return self.track.codec if self.track else None

    def reset(self) -> None:
        self.init = None
        self.track = None
        for subscriber in self.subscribers:
            subscriber.clear()

    def close(self) -> None:
        self.reset()
        for subscriber in list(self.subscribers):
            subscriber.close()


class Relay:
    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.channels: dict[str, RelayChannel] = {}

    def set_channels(self, camera_ids: list[str]) -> None:
        for camera_id in camera_ids:
            self.channels.setdefault(camera_id, RelayChannel(camera_id))
        for camera_id in list(self.channels):
            if camera_id not in camera_ids:
                self.channels.pop(camera_id).close()

    def deliver(self, event: Delivered) -> None:
        channel = self.channels.get(ids.to_str(event.camera_id))
        if channel is None:
            return
        channel.publish(RelayItem(event.kind, event.stream_id, event.seq, event.capture_ms, event.pts_us,
                                  event.duration_us, event.fragment, self.clock.wall_ms(),
                                  (event.verified_ns - event.t_rx) / 1e6, (event.verified_ns - event.send_ns) / 1e6,
                                  event.q))

    def reset(self, camera_id: str) -> None:
        channel = self.channels.get(camera_id)
        if channel is not None:
            channel.reset()

    def reset_all(self) -> None:
        """Revocation, lease expiry, disconnect: the playback buffers of the old key are discarded."""
        for channel in self.channels.values():
            channel.reset()
