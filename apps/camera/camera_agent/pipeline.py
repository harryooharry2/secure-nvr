"""FFmpeg input pipelines normalised to the PRD camera format (FR-01, FR-02A).

H.264 Main, 1280x720 yuv420p, 15 fps, GOP 3 (an IDR every 200 ms fragment), no B-frames,
1.5 Mbps, fragmented MP4 on stdout. FFmpeg runs from an argument array (no shell); MP4 input
is restricted to the `file` protocol inside the asset directory and paced at 1x with -re
(no initial burst, so a fragment's capture time = FFmpeg start + PTS is never in the future).
"""

from __future__ import annotations

import asyncio
import shutil
from collections import deque
from pathlib import Path
from typing import AsyncIterator

from nvrproto.fmp4 import Fmp4Error, Fmp4Splitter, Segment

READ_CHUNK = 64 * 1024
STDERR_LINES = 20
STOP_TIMEOUT_S = 3.0

VIDEO_FILTER = ("scale=1280:720:force_original_aspect_ratio=decrease,"
                "pad=1280:720:(ow-iw)/2:(oh-ih)/2,fps=15,format=yuv420p")
ENCODE_ARGS = [
    "-map", "0:v:0", "-an", "-sn", "-dn", "-vf", VIDEO_FILTER,
    "-c:v", "libx264", "-preset", "veryfast", "-tune", "zerolatency", "-profile:v", "main",
    "-b:v", "1500k", "-maxrate", "1500k", "-bufsize", "1500k",
    "-g", "3", "-keyint_min", "3", "-sc_threshold", "0", "-bf", "0",
    "-x264-params", "scenecut=0:open-gop=0", "-force_key_frames", "expr:eq(mod(n,3),0)",
    "-f", "mp4", "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-flush_packets", "1", "pipe:1",
]


class SourceError(Exception):
    """The input could not be decoded/encoded (SOURCE_ERROR)."""


def ffmpeg_binary() -> str:
    path = shutil.which("ffmpeg")
    if path is None:
        raise SourceError("ffmpeg is not installed")
    return path


def mp4_command(path: Path, start_s: float = 0.0) -> list[str]:
    """`start_s` resumes at the player's position (input seek; output timestamps still start at 0)."""
    seek = ["-ss", f"{start_s:.3f}"] if start_s > 0 else []
    return [ffmpeg_binary(), "-hide_banner", "-nostdin", "-loglevel", "error", "-protocol_whitelist", "file",
            "-re", "-readrate_initial_burst", "0", *seek, "-i", f"file:{path}", *ENCODE_ARGS]


def webm_command() -> list[str]:
    """Browser MediaRecorder output (VP8 WebM, variable frame rate) as one continuous stdin input."""
    return [ffmpeg_binary(), "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "pipe",
            "-probesize", "256k", "-analyzeduration", "500000", "-f", "webm", "-i", "pipe:0", *ENCODE_ARGS]


class FfmpegSource:
    def __init__(self, command: list[str], cwd: Path, feed_stdin: bool = False) -> None:
        self.command = command
        self.cwd = cwd
        self.feed_stdin = feed_stdin
        self.process: asyncio.subprocess.Process | None = None
        self.splitter = Fmp4Splitter()
        self._stderr: deque[str] = deque(maxlen=STDERR_LINES)
        self._stderr_task: asyncio.Task | None = None

    async def start(self) -> None:
        self.process = await asyncio.create_subprocess_exec(
            *self.command, cwd=str(self.cwd), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if self.feed_stdin else asyncio.subprocess.DEVNULL)
        self._stderr_task = asyncio.create_task(self._read_stderr())

    async def _read_stderr(self) -> None:
        assert self.process is not None and self.process.stderr is not None
        async for line in self.process.stderr:
            self._stderr.append(line.decode(errors="replace").rstrip())

    def error_text(self) -> str:
        return " | ".join(self._stderr)[-500:] or "ffmpeg failed"

    async def segments(self) -> AsyncIterator[Segment]:
        assert self.process is not None and self.process.stdout is not None
        while True:
            chunk = await self.process.stdout.read(READ_CHUNK)
            if not chunk:
                break
            try:
                for segment in self.splitter.feed(chunk):
                    yield segment
            except Fmp4Error as exc:
                raise SourceError(f"encoder produced invalid fMP4: {exc}") from exc
        code = await self.process.wait()
        if self._stderr_task is not None:
            await self._stderr_task
        if code != 0:
            raise SourceError(self.error_text())

    async def write(self, data: bytes) -> None:
        assert self.process is not None and self.process.stdin is not None
        self.process.stdin.write(data)
        await self.process.stdin.drain()

    async def close_input(self) -> None:
        if self.process is not None and self.process.stdin is not None and not self.process.stdin.is_closing():
            self.process.stdin.close()

    async def _discard_output(self) -> None:
        assert self.process is not None and self.process.stdout is not None
        while await self.process.stdout.read(READ_CHUNK):
            pass

    async def stop(self) -> None:
        """Terminates FFmpeg; stdout is drained meanwhile because wait() only returns once pipes close."""
        process = self.process
        if process is None:
            return
        drain = asyncio.create_task(self._discard_output())
        try:
            if process.returncode is None:
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), STOP_TIMEOUT_S)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        finally:
            drain.cancel()
            await asyncio.gather(drain, return_exceptions=True)
            if self._stderr_task is not None:
                self._stderr_task.cancel()
                await asyncio.gather(self._stderr_task, return_exceptions=True)
