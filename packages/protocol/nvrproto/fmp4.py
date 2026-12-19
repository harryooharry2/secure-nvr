"""Splits a fragmented-MP4 byte stream into init (ftyp+moov) and media (moof+mdat) segments.

Segments are delimited by MP4 box lengths, never by how stdout reads were chunked.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .envelope import KIND_INIT, KIND_MEDIA

MAX_BOX_BYTES = 16 * 1024 * 1024
CONTAINERS = {"moov", "trak", "mdia", "minf", "stbl", "mvex", "moof", "traf"}


class Fmp4Error(ValueError):
    pass


@dataclass(frozen=True)
class Segment:
    kind: int
    data: bytes
    pts_us: int
    duration_us: int
    samples: int


def iter_boxes(data: bytes, start: int = 0, end: int | None = None):
    """Yields (type, payload_start, box_end) for the boxes in data[start:end]."""
    end = len(data) if end is None else end
    offset = start
    while offset + 8 <= end:
        size, kind = struct.unpack_from(">I4s", data, offset)
        header = 8
        if size == 1:
            if offset + 16 > end:
                raise Fmp4Error("truncated largesize box")
            size = struct.unpack_from(">Q", data, offset + 8)[0]
            header = 16
        if size < header or offset + size > end:
            raise Fmp4Error("invalid box size")
        yield kind.decode("latin1"), offset + header, offset + size
        offset += size
    if offset != end:
        raise Fmp4Error("trailing bytes inside container")


def find_box(data: bytes, path: list[str], start: int = 0, end: int | None = None):
    """Finds the first box following a path of container types; returns (payload_start, box_end)."""
    for kind, payload, box_end in iter_boxes(data, start, end):
        if kind != path[0]:
            continue
        if len(path) == 1:
            return payload, box_end
        if kind == "stsd":
            found = find_box(data, path[1:], payload + 8, box_end)
        elif kind in ("avc1", "avc3"):
            found = find_box(data, path[1:], payload + 78, box_end)
        else:
            found = find_box(data, path[1:], payload, box_end)
        if found is not None:
            return found
    return None


@dataclass
class TrackInfo:
    timescale: int
    default_duration: int
    codec: str


def parse_init(init: bytes) -> TrackInfo:
    moov = find_box(init, ["moov"])
    if moov is None:
        raise Fmp4Error("init segment has no moov")
    mdhd = find_box(init, ["moov", "trak", "mdia", "mdhd"])
    if mdhd is None:
        raise Fmp4Error("no mdhd")
    payload = mdhd[0]
    version = init[payload]
    offset = payload + 4 + (16 if version == 1 else 8)
    timescale = struct.unpack_from(">I", init, offset)[0]
    if timescale == 0:
        raise Fmp4Error("zero timescale")
    default_duration = 0
    trex = find_box(init, ["moov", "mvex", "trex"])
    if trex is not None:
        default_duration = struct.unpack_from(">I", init, trex[0] + 4 + 8)[0]
    codec = "avc1.42E01E"
    avcc = find_box(init, ["moov", "trak", "mdia", "minf", "stbl", "stsd", "avc1", "avcC"])
    if avcc is not None:
        profile, compat, level = init[avcc[0] + 1], init[avcc[0] + 2], init[avcc[0] + 3]
        codec = f"avc1.{profile:02X}{compat:02X}{level:02X}"
    return TrackInfo(timescale, default_duration, codec)


def parse_media_timing(media: bytes, track: TrackInfo) -> tuple[int, int, int]:
    """Returns (base decode time, total duration, sample count) in track timescale units."""
    traf = find_box(media, ["moof", "traf"])
    if traf is None:
        raise Fmp4Error("moof without traf")
    base_time = 0
    default_duration = track.default_duration
    total = 0
    samples = 0
    for kind, payload, end in iter_boxes(media, traf[0], traf[1]):
        if kind == "tfhd":
            flags = int.from_bytes(media[payload + 1:payload + 4], "big")
            offset = payload + 8
            if flags & 0x01:
                offset += 8
            if flags & 0x02:
                offset += 4
            if flags & 0x08:
                default_duration = struct.unpack_from(">I", media, offset)[0]
        elif kind == "tfdt":
            version = media[payload]
            base_time = struct.unpack_from(">Q" if version == 1 else ">I", media, payload + 4)[0]
        elif kind == "trun":
            flags = int.from_bytes(media[payload + 1:payload + 4], "big")
            count = struct.unpack_from(">I", media, payload + 4)[0]
            offset = payload + 8
            if flags & 0x01:
                offset += 4
            if flags & 0x04:
                offset += 4
            per_sample = sum(4 for bit in (0x100, 0x200, 0x400, 0x800) if flags & bit)
            for _ in range(count):
                if flags & 0x100:
                    total += struct.unpack_from(">I", media, offset)[0]
                else:
                    total += default_duration
                offset += per_sample
            samples += count
    return base_time, total, samples


class Fmp4Splitter:
    def __init__(self) -> None:
        self._buffer = bytearray()
        self._init_parts: list[bytes] = []
        self._media_parts: list[bytes] = []
        self._have_moof = False
        self.init: bytes | None = None
        self.track: TrackInfo | None = None

    def feed(self, data: bytes) -> list[Segment]:
        self._buffer += data
        segments: list[Segment] = []
        while True:
            box = self._next_box()
            if box is None:
                return segments
            kind, raw = box
            segment = self._on_box(kind, raw)
            if segment is not None:
                segments.append(segment)

    def _next_box(self) -> tuple[str, bytes] | None:
        buffer = self._buffer
        if len(buffer) < 8:
            return None
        size = int.from_bytes(buffer[0:4], "big")
        kind = bytes(buffer[4:8]).decode("latin1")
        header = 8
        if size == 1:
            if len(buffer) < 16:
                return None
            size = int.from_bytes(buffer[8:16], "big")
            header = 16
        elif size == 0:
            raise Fmp4Error("open-ended box is not supported in a live stream")
        if size < header:
            raise Fmp4Error("invalid box size")
        if size > MAX_BOX_BYTES:
            raise Fmp4Error("box exceeds size limit")
        if len(buffer) < size:
            return None
        raw = bytes(buffer[:size])
        del buffer[:size]
        return kind, raw

    def _on_box(self, kind: str, raw: bytes) -> Segment | None:
        if self.init is None:
            if kind == "moof" or kind == "mdat":
                raise Fmp4Error("media box before init segment")
            self._init_parts.append(raw)
            if kind == "moov":
                self.init = b"".join(self._init_parts)
                self.track = parse_init(self.init)
                self._init_parts = []
                return Segment(KIND_INIT, self.init, 0, 0, 0)
            return None
        if kind == "moof":
            if self._have_moof:
                raise Fmp4Error("moof without mdat")
            self._media_parts.append(raw)
            self._have_moof = True
            return None
        if kind == "mdat":
            if not self._have_moof:
                raise Fmp4Error("mdat without moof")
            self._media_parts.append(raw)
            media = b"".join(self._media_parts)
            self._media_parts = []
            self._have_moof = False
            assert self.track is not None
            base, duration, samples = parse_media_timing(media, self.track)
            scale = self.track.timescale
            return Segment(KIND_MEDIA, media, base * 1_000_000 // scale, duration * 1_000_000 // scale, samples)
        if kind in ("styp", "sidx", "prft"):
            self._media_parts.append(raw)
        return None
