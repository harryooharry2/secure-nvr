"""fMP4 splitting against real FFmpeg output encoded with the PRD camera settings."""

import random
import shutil
import struct
import subprocess

import pytest

from nvrproto.envelope import KIND_INIT, KIND_MEDIA
from nvrproto.fmp4 import MAX_BOX_BYTES, Fmp4Error, Fmp4Splitter, iter_boxes, parse_init

FFMPEG = shutil.which("ffmpeg")
pytestmark = pytest.mark.skipif(FFMPEG is None, reason="ffmpeg not installed")


@pytest.fixture(scope="module")
def stream_bytes() -> bytes:
    command = [
        FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
        "-f", "lavfi", "-i", "testsrc2=size=1280x720:rate=15:duration=2",
        "-vf", "format=yuv420p", "-c:v", "libx264", "-preset", "veryfast", "-tune", "zerolatency",
        "-profile:v", "main", "-b:v", "1500k", "-maxrate", "1500k", "-bufsize", "1500k",
        "-g", "3", "-keyint_min", "3", "-sc_threshold", "0", "-bf", "0",
        "-x264-params", "scenecut=0:open-gop=0", "-force_key_frames", "expr:eq(mod(n,3),0)",
        "-f", "mp4", "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-flush_packets", "1", "pipe:1",
    ]
    return subprocess.run(command, check=True, capture_output=True, timeout=60).stdout


def split_in_random_chunks(data: bytes, seed: int) -> list:
    rng = random.Random(seed)
    splitter = Fmp4Splitter()
    segments = []
    offset = 0
    while offset < len(data):
        size = rng.randint(1, 4096)
        segments += splitter.feed(data[offset:offset + size])
        offset += size
    return segments


def without_trailer(data: bytes) -> bytes:
    """Drops the `mfra` index FFmpeg appends on exit; live playback never needs it."""
    kept = b""
    start = 0
    for kind, _, end in iter_boxes(data):
        if kind != "mfra":
            kept += data[start:end]
        start = end
    return kept


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_split_is_independent_of_read_chunking(stream_bytes, seed):
    segments = split_in_random_chunks(stream_bytes, seed)
    assert segments[0].kind == KIND_INIT
    media = segments[1:]
    assert len(media) == 10 and all(s.kind == KIND_MEDIA for s in media)
    assert b"".join(s.data for s in segments) == without_trailer(stream_bytes)
    assert all(s.samples == 3 and s.duration_us == 200_000 for s in media)
    assert [s.pts_us for s in media] == [n * 200_000 for n in range(10)]


def test_init_track_info(stream_bytes):
    init = split_in_random_chunks(stream_bytes, 0)[0].data
    track = parse_init(init)
    assert track.timescale > 0
    assert track.codec.startswith("avc1.4D")  # Main profile


def test_media_before_init_is_rejected():
    moof = struct.pack(">I4s", 8, b"moof")
    with pytest.raises(Fmp4Error):
        Fmp4Splitter().feed(moof)


def test_open_ended_and_oversized_boxes_are_rejected():
    with pytest.raises(Fmp4Error):
        Fmp4Splitter().feed(struct.pack(">I4s", 0, b"mdat"))
    with pytest.raises(Fmp4Error):
        Fmp4Splitter().feed(struct.pack(">I4s", MAX_BOX_BYTES + 1, b"mdat"))
    with pytest.raises(Fmp4Error):
        Fmp4Splitter().feed(struct.pack(">I4s", 4, b"free"))


def test_mdat_without_moof_is_rejected(stream_bytes):
    splitter = Fmp4Splitter()
    init = split_in_random_chunks(stream_bytes, 0)[0].data
    splitter.feed(init)
    with pytest.raises(Fmp4Error):
        splitter.feed(struct.pack(">I4s", 8, b"mdat"))
