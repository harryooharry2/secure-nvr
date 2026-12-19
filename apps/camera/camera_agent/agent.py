"""Camera agent: one process per camera (own Ed25519 identity, own Keychain item).

The agent enrolls with Security (P1), then streams the selected input to the NVR over P2.
Every stream - first connection, reconnect, loop iteration, resume after a pause, seek or new
input - gets a new streamID and K_up from the NVR, so sequence numbers (GCM nonces) restart
only under a fresh key. Its Unix socket is reachable only by the Supervisor gateway.

Stream state (v1.1, playback.py): source playback, the transmission switch and dashboard
presence are tracked separately. A pause stops the encoder and closes the stream at once
(no queued or stale fragments survive it); a resume opens a new stream at the player's
position. Changes are pushed to the gateway on /events with a strictly increasing stateVersion.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import aiohttp
from aiohttp import web

from nvrproto import cryptostats, ids
from nvrproto.clock import Clock, SystemClock
from nvrproto.config import Paths, SystemConfig, camera_socket_name
from nvrproto.enrollment import EnrollmentClient, EnrollmentError, EnrollmentRunner
from nvrproto.envelope import KIND_MEDIA
from nvrproto.errors import ApiError
from nvrproto.fmp4 import Segment
from nvrproto.keystore import KeyStore
from nvrproto.metrics import RateWindow, process_usage
from nvrproto.tlsclient import PeerIdentityError
from nvrproto.webutil import MAX_BODY_BYTES, error_middleware, json_response, read_json, roles_middleware, \
    start_unix_site

from .pipeline import FfmpegSource, SourceError, mp4_command, webm_command
from .playback import ACTIONS, SEEK_TOLERANCE_S, PlaybackClock, StateVersions, effective_state, event_type
from .uplink import IngestLink, LinkClosed

log = logging.getLogger("camera.agent")

OPERATOR_ROLES = ("camera_operator", "system")
STATS_WINDOW_S = 5.0
STATUS_EVERY_S = 5.0
RETRY_MIN_S = 1.0
RETRY_MAX_S = 30.0
ACK_DRAIN_S = 3.0
TERMINAL_STATES = ("ENDED", "SOURCE_ERROR", "STOPPED", "ERROR")
VIDEO_ID = re.compile(r"[A-Za-z0-9_-]{11}")
CAPTURE_QUEUE_CHUNKS = 256
CAPTURE_MAX_MESSAGE = 8 * 1024 * 1024
CAPTURE_STALL_S = 10.0
CAPTURE_POLL_S = 0.25
CAPTURE_CONTROLS = ("pause", "resume", "ended")
MAX_POSITION_S = 24 * 3600.0
EVENT_QUEUE = 256


@dataclass(frozen=True)
class InputSpec:
    revision: int
    type: str
    path: Path | None
    loop: bool
    video_id: str | None = None
    duration: float | None = None


def parse_position(value, name: str = "positionSec") -> float | None:
    if value is None:
        return None
    if type(value) not in (int, float) or not 0 <= value <= MAX_POSITION_S:
        raise ApiError(422, "INVALID_INPUT", f"{name} must be a number of seconds")
    return float(value)


def parse_input(body: dict, assets_dir: Path) -> InputSpec:
    revision = body.get("sourceRevision")
    if type(revision) is not int or revision < 0:
        raise ApiError(422, "INVALID_INPUT", "sourceRevision must be a non-negative integer")
    if body.get("type") == "YOUTUBE":
        video_id = body.get("videoId")
        if not isinstance(video_id, str) or not VIDEO_ID.fullmatch(video_id):
            raise ApiError(422, "INVALID_INPUT", "videoId must be an 11-character YouTube id")
        return InputSpec(revision, "YOUTUBE", None, False, video_id)
    if body.get("type") != "MP4":
        raise ApiError(422, "UNSUPPORTED_SOURCE", "type must be MP4 or YOUTUBE")
    raw = body.get("path")
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ApiError(422, "INVALID_PATH", "path is required")
    root = assets_dir.resolve()
    path = (root / raw).resolve()
    if not path.is_relative_to(root) or path.suffix.lower() != ".mp4" or not path.is_file():
        raise ApiError(422, "INVALID_PATH", "path must name an MP4 file inside the asset directory")
    return InputSpec(revision, "MP4", path, bool(body.get("loop", False)),
                     duration=parse_position(body.get("durationSec"), "durationSec"))


class CaptureInput:
    """Browser WebM bytes for one YouTube job (FR-02), in arrival order, from exactly one socket.

    The bounded queue gives TCP backpressure up to the browser; the stream ends when the socket
    closes, the job stops, or no data arrives for CAPTURE_STALL_S while not paused. A pause
    drops everything queued and arriving until the browser announces a new recorder ("resume");
    each recorder is a complete WebM stream and goes to a new encoder and a new P2 stream.
    """

    WAITING = object()

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(CAPTURE_QUEUE_CHUNKS)
        self.socket: web.WebSocketResponse | None = None
        self.first_ms: int | None = None
        self.segment_ms: int | None = None
        self.received = 0
        self.paused = False
        self.ended = False
        self.end_reason: str | None = None
        self._last_data = time.monotonic()
        self._arrived = asyncio.Event()

    def attach(self, socket: web.WebSocketResponse) -> None:
        if self.socket is not None or self.ended:
            raise ApiError(409, "CAPTURE_BUSY", "this capture already had a browser connection")
        self.socket = socket
        self._last_data = time.monotonic()

    async def put(self, data: bytes) -> bool:
        if self.ended:
            return False
        if self.paused:
            return True
        now_ms = self.clock.wall_ms()
        if self.first_ms is None:
            self.first_ms = now_ms
        if self.segment_ms is None:
            self.segment_ms = now_ms
        self.received += len(data)
        await self.queue.put(data)
        self._arrived.set()
        return not self.ended

    def pause(self) -> None:
        self.paused = True
        self._drain()

    def resume(self) -> None:
        self.paused = False
        self.segment_ms = None
        self._last_data = time.monotonic()
        self._arrived.set()

    def finish(self, reason: str) -> None:
        if not self.ended:
            self.ended, self.end_reason = True, reason
        self._arrived.set()

    def _drain(self) -> None:
        while not self.queue.empty():
            self.queue.get_nowait()

    def _stalled(self) -> bool:
        if not self.paused and time.monotonic() - self._last_data > CAPTURE_STALL_S:
            self.finish("capture stalled")
        return self.ended

    async def get(self) -> bytes | None:
        """Next chunk, or None once the input has ended (socket closed, stopped or stalled)."""
        while True:
            if not self.queue.empty():
                self._last_data = time.monotonic()
                return self.queue.get_nowait()
            if self.ended or self._stalled():
                return None
            try:
                data = await asyncio.wait_for(self.queue.get(), CAPTURE_POLL_S)
            except asyncio.TimeoutError:
                continue
            self._last_data = time.monotonic()
            return data

    async def next_start(self, timeout_s: float):
        """First chunk of the next recorder, None once the share ended, or WAITING (paused / no data yet)."""
        deadline = time.monotonic() + timeout_s
        while True:
            if self.ended or self._stalled():
                return None
            if not self.paused and not self.queue.empty():
                self._last_data = time.monotonic()
                return self.queue.get_nowait()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return self.WAITING
            self._arrived.clear()
            try:
                await asyncio.wait_for(self._arrived.wait(), min(remaining, CAPTURE_POLL_S))
            except asyncio.TimeoutError:
                pass

    async def send_control(self, action: str) -> None:
        """Asks the Camera dashboard to pause or play the source player (NVR-side operator command)."""
        if self.socket is not None and not self.socket.closed:
            try:
                await self.socket.send_str(json.dumps({"type": "control", "action": action}))
            except (ConnectionError, RuntimeError):
                pass

    async def close(self, reason: str) -> None:
        self.finish(reason)
        self._drain()
        if self.socket is not None and not self.socket.closed:
            await self.socket.close(message=reason.encode()[:120])


class SendJob:
    def __init__(self, agent: "CameraAgent", spec: InputSpec) -> None:
        self.agent = agent
        self.spec = spec
        self.job_id = str(uuid.uuid4())
        self.send_state = "STARTING"
        self.connection = "CONNECTING"
        self.error: str | None = None
        self.link: IngestLink | None = None
        self.capture = CaptureInput(agent.clock) if spec.type == "YOUTUBE" else None
        self.loops = 0
        self.played = False
        self.last_stream_id: bytes | None = None
        self.last_frame_seq = -1
        self.rate = RateWindow(STATS_WINDOW_S)
        self._reported: str | None = None
        self._last_report = 0.0
        self._stopping = False
        self._wake = asyncio.Event()
        self._changed = asyncio.Event()
        self._generation = 0
        self._interrupt_reason = "PAUSED"
        self._pump: asyncio.Task | None = None
        self.task: asyncio.Task | None = None

    @property
    def finished(self) -> bool:
        return self.task is not None and self.task.done()

    @property
    def active(self) -> bool:
        return self.task is not None and not self.task.done()

    def start(self) -> None:
        self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        was_active = self.active
        self._stopping = True
        self._wake.set()
        self.interrupt("STOPPED")
        if self.task is not None and not self.task.done():
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
        if self.capture is not None:
            await self.capture.close("stopped by operator")
        self.connection = "DISCONNECTED"
        if was_active:
            self.set_state("STOPPED")
        else:
            self.agent.publish()

    def set_state(self, state: str, error: str | None = None, *, keep_error: bool = False) -> None:
        changed = state != self.send_state or (not keep_error and error != self.error)
        self.send_state = state
        if not keep_error:
            self.error = error
        if changed:
            self.agent.publish()

    def set_connection(self, connection: str) -> None:
        if connection != self.connection:
            self.connection = connection
            self.agent.publish()

    def interrupt(self, reason: str) -> None:
        """Stops sending now (pause, seek, end, dashboard closed); the run loop then closes the stream."""
        self._generation += 1
        self._interrupt_reason = reason
        if self._pump is not None and not self._pump.done():
            self._pump.cancel()
        self._changed.set()

    def wake(self) -> None:
        self._changed.set()

    def _on_ack(self, seq: int) -> None:
        if seq >= 1 and self.send_state == "STARTING":
            self.set_state("STREAMING")

    def hold_state(self) -> str | None:
        """Why frames may not be sent right now (None: they may)."""
        if self.agent.presence == "GONE":
            return "DISCONNECTED"
        playback = self.agent.playback
        if playback.ended:
            return "ENDED"
        if not playback.playing:
            return "PAUSED"
        return None

    async def _run(self) -> None:
        try:
            await self._run_loop()
        finally:
            if self.capture is not None:
                await self.capture.close("send job finished")

    async def _run_loop(self) -> None:
        backoff = RETRY_MIN_S
        while not self._stopping:
            identity = self.agent.enrollment.identity()
            if identity is None:
                self.set_state("ERROR", "NOT_ENROLLED")
                return
            client = self.agent.enrollment.mtls_client("nvr", self.agent.config.nvr_id, identity)
            link = IngestLink(client, self.agent.config.nvr_mtls_url(), self.agent.config.nvr_id,
                              self.agent.camera_id, self.agent.clock)
            link.on_ack = self._on_ack
            self.link = link
            try:
                self.set_connection("CONNECTING")
                await link.connect()
                self.set_connection("CONNECTED")
                backoff = RETRY_MIN_S
                await self._stream(link)
                self.set_state("ENDED", self.error)
                return
            except SourceError as exc:
                self.set_state("SOURCE_ERROR", str(exc)[:300])
                log.warning("camera %s source error: %s", self.agent.short_id, self.error)
                return
            except aiohttp.WSServerHandshakeError as exc:
                self.error = "NOT_AUTHORIZED" if exc.status == 403 else f"NVR_HTTP_{exc.status}"
            except LinkClosed as exc:
                self.error = exc.code
            except PeerIdentityError:
                self.error = "NVR_IDENTITY_MISMATCH"
            except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as exc:
                self.error = f"NVR_UNREACHABLE ({type(exc).__name__})"
            finally:
                await link.close()
                await client.close()
            self.set_connection("DISCONNECTED")
            if self.capture is not None and self.capture.first_ms is not None:
                # The browser's WebM stream cannot be re-entered mid-stream: the operator re-selects the tab.
                self.set_state("ENDED", f"SHARE_ENDED ({self.error})")
                await self.capture.close("NVR link lost")
                return
            self.set_state("STARTING", keep_error=True)
            log.info("camera %s ingest interrupted (%s); retrying in %.0fs", self.agent.short_id, self.error, backoff)
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), backoff)
            except asyncio.TimeoutError:
                pass
            backoff = min(RETRY_MAX_S, backoff * 2)

    async def _wait_sendable(self, link: IngestLink) -> None:
        """Holds while paused / ended / dashboard closed; STATUS keeps the NVR informed (and the link alive)."""
        while True:
            self._changed.clear()
            held = self.hold_state()
            if held is None:
                if self.send_state in ("PAUSED", "ENDED", "DISCONNECTED"):
                    self.set_state("STARTING")
                return
            self.set_state(held)
            await self._report(link)
            if link.closed:
                raise LinkClosed(link.error or "NVR_CLOSED", "ingest connection closed")
            try:
                await asyncio.wait_for(self._changed.wait(), STATUS_EVERY_S)
            except asyncio.TimeoutError:
                pass

    async def _stream(self, link: IngestLink) -> None:
        """Streams until the input ends for good; pauses, seeks and loops each end the current stream."""
        if self.capture is not None:
            await self._stream_capture(link, self.capture)
            return
        assert self.spec.path is not None
        playback = self.agent.playback
        while True:
            await self._wait_sendable(link)
            generation = self._generation
            outcome = await self._file_pass(link, playback.start_position(), generation)
            if outcome != "EOF":
                continue
            if self.spec.loop:
                self.loops += 1
                playback.set(playback.playing, 0.0)
            else:
                playback.set(False, playback.duration, ended=True)

    async def _file_pass(self, link: IngestLink, position: float, generation: int) -> str:
        await link.open_stream()
        self.last_stream_id = link.stream_id
        source = FfmpegSource(mp4_command(self.spec.path, position), self.agent.paths.assets_dir)
        await source.start()
        try:
            return await self._run_pass(link, source, generation, self._pump_file(link, source),
                                        "LOOP" if self.spec.loop else "ENDED")
        finally:
            await source.stop()

    async def _run_pass(self, link: IngestLink, source: FfmpegSource, generation: int, pump, eof_reason: str) -> str:
        """Runs one stream's sending task; an interrupt cancels it and closes the stream before anything else."""
        if generation != self._generation:
            pump.close()
            await link.close_stream(self._interrupt_reason)
            return self._interrupt_reason
        self._pump = asyncio.create_task(pump)
        try:
            await asyncio.wait({self._pump})
        finally:
            if not self._pump.done():
                self._pump.cancel()
                await asyncio.gather(self._pump, return_exceptions=True)
        if self._pump.cancelled():
            # STREAM_CLOSE first: the NVR resets the channel and drops everything queued for this stream.
            await link.close_stream(self._interrupt_reason)
            log.info("camera %s stream interrupted (%s) after seq %d", self.agent.short_id,
                     self._interrupt_reason, self.last_frame_seq)
            return self._interrupt_reason
        last_seq = self._pump.result()
        await source.stop()
        await link.wait_ack(last_seq, ACK_DRAIN_S)
        await link.close_stream(eof_reason)
        return "EOF"

    async def _pump_file(self, link: IngestLink, source: FfmpegSource) -> int:
        started_ms = self.agent.clock.wall_ms()
        started_mono = time.monotonic()
        last_seq = -1
        async for segment in source.segments():
            if segment.kind == KIND_MEDIA:
                await self._hold_until_captured(segment, started_mono)
            last_seq = await self._send(link, segment, self._capture_ms(segment, started_ms))
            await self._report(link)
        return last_seq

    async def _send(self, link: IngestLink, segment: Segment, capture_ms: int) -> int:
        seq = await link.send_segment(segment, capture_ms)
        self.last_frame_seq = seq
        if segment.kind == KIND_MEDIA:
            self.rate.add(segment.samples, len(segment.data))
        return seq

    async def _stream_capture(self, link: IngestLink, capture: CaptureInput) -> None:
        """YouTube tab capture: each recorder (start, or resume after a pause) is a new encoder and stream."""
        while True:
            await self._wait_sendable(link)
            generation = self._generation
            first = await capture.next_start(STATUS_EVERY_S)
            if first is CaptureInput.WAITING:
                await self._report(link)
                if link.closed:
                    raise LinkClosed(link.error or "NVR_CLOSED", "ingest connection closed")
                continue
            if first is None:
                self.error = f"SHARE_ENDED ({capture.end_reason})"
                return
            outcome = await self._capture_pass(link, capture, first, generation)
            if outcome == "EOF":
                self.error = f"SHARE_ENDED ({capture.end_reason})"
                return

    async def _capture_pass(self, link: IngestLink, capture: CaptureInput, first: bytes, generation: int) -> str:
        await link.open_stream()
        self.last_stream_id = link.stream_id
        source = FfmpegSource(webm_command(), self.agent.paths.tmp_dir, feed_stdin=True)
        await source.start()
        feeder = asyncio.create_task(self._feed_capture(source, first, capture))
        started_ms = capture.segment_ms or self.agent.clock.wall_ms()
        try:
            return await self._run_pass(link, source, generation, self._pump_capture(link, source, started_ms),
                                        "ENDED")
        finally:
            feeder.cancel()
            await asyncio.gather(feeder, return_exceptions=True)
            await source.stop()

    async def _pump_capture(self, link: IngestLink, source: FfmpegSource, started_ms: int) -> int:
        last_seq = -1
        async for segment in source.segments():
            capture_ms = min(started_ms + segment.pts_us // 1000, self.agent.clock.wall_ms())
            last_seq = await self._send(link, segment, capture_ms)
            await self._report(link)
        return last_seq

    @staticmethod
    async def _feed_capture(source: FfmpegSource, first: bytes, capture: CaptureInput) -> None:
        try:
            data: bytes | None = first
            while data is not None:
                await source.write(data)
                data = await capture.get()
        except (BrokenPipeError, ConnectionResetError):
            capture.finish("encoder closed its input")
        finally:
            await source.close_input()

    @staticmethod
    async def _hold_until_captured(segment: Segment, started_mono: float) -> None:
        """A camera cannot emit a fragment before its last frame exists; FFmpeg flushes early at EOF."""
        due = started_mono + (segment.pts_us + segment.duration_us) / 1_000_000
        delay = due - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)

    @staticmethod
    def _capture_ms(segment: Segment, started_ms: int) -> int:
        """Input time of the fragment's first frame: FFmpeg start (wall clock) + source PTS at 1x."""
        return started_ms + segment.pts_us // 1000

    async def _report(self, link: IngestLink) -> None:
        now = time.monotonic()
        if self.send_state != self._reported or now - self._last_report >= STATUS_EVERY_S:
            self._reported, self._last_report = self.send_state, now
            await link.report(self.spec.type, self.send_state)

    def public(self) -> dict:
        fps, bitrate = self.rate.values() if self.send_state == "STREAMING" else (0.0, 0)
        link = self.link
        return {"jobId": self.job_id, "sendState": self.send_state, "connection": self.connection,
                "inputType": self.spec.type, "sourceRevision": self.spec.revision, "fps": fps,
                "bitrateBps": bitrate, "lastAckMs": link.last_ack_ms if link else None,
                "keyId": link.key_id() if link and link.stream_id else None,
                "streamId": ids.short(link.stream_id) if link and link.stream_id else None,
                "error": self.error, "sent": link.sent if link else 0,
                "acked": link.last_ack_seq + 1 if link else 0, "loops": self.loops,
                "captureBytes": self.capture.received if self.capture else None,
                "capturePaused": self.capture.paused if self.capture else None,
                "transmission": "ENABLED" if self.active else "DISABLED",
                "lastFrameSequence": self.last_frame_seq}


IDLE_JOB = {"jobId": None, "sendState": "IDLE", "connection": "DISCONNECTED", "inputType": None,
            "sourceRevision": None, "fps": 0.0, "bitrateBps": 0, "lastAckMs": None, "keyId": None,
            "streamId": None, "error": None, "sent": 0, "acked": 0, "loops": 0, "captureBytes": None,
            "capturePaused": None, "transmission": "DISABLED", "lastFrameSequence": -1}


class CameraAgent:
    def __init__(self, paths: Paths, config: SystemConfig, keystore: KeyStore, camera_id: str,
                 clock: Clock | None = None) -> None:
        if not ids.is_uuid(camera_id):
            raise ValueError("camera id must be a UUID")
        self.paths = paths
        self.config = config
        self.camera_id = camera_id
        self.short_id = ids.short(camera_id)
        self.clock = clock or SystemClock()
        self.enrollment = EnrollmentClient(paths, config, keystore, "camera", camera_id)
        self.runner = EnrollmentRunner(self.enrollment)
        self.job: SendJob | None = None
        self.playback = PlaybackClock()
        self.presence = "UNKNOWN"
        self.versions = StateVersions(self.clock.wall_ms)
        self.state_version = self.versions.value
        self._published: tuple | None = None
        self._subscribers: set[asyncio.Queue] = set()
        self._background: set[asyncio.Task] = set()
        self._runner: web.AppRunner | None = None
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self._job_lock = asyncio.Lock()

    @property
    def socket_path(self) -> Path:
        return self.paths.socket(camera_socket_name(self.camera_id))

    async def start(self) -> None:
        self._runner = web.AppRunner(self.ui_app(), access_log=None)
        await self._runner.setup()
        await start_unix_site(self._runner, self.socket_path)
        self._tasks.append(asyncio.create_task(self.runner.run(self._stop)))
        log.info("camera %s agent started", self.short_id)

    async def stop(self) -> None:
        self._stop.set()
        if self.job is not None:
            await self.job.stop()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._runner is not None:
            await self._runner.cleanup()
        await self.enrollment.close()
        self.socket_path.unlink(missing_ok=True)

    # ------------------------------------------------------------------ state
    def stream_state(self) -> str:
        job = self.job
        if job is None:
            return "IDLE"
        if job.active:
            # A hold takes effect immediately: interrupt() has already cancelled the sending task.
            held = job.hold_state()
            if held is not None:
                return held
        return effective_state(job.send_state, job.connection == "CONNECTED", self.presence == "GONE" and job.active,
                               job.error)

    def state_event(self, kind: str) -> dict:
        job = self.job
        stream_id = job.last_stream_id if job else None
        return {"type": kind, "cameraId": self.camera_id, "streamId": ids.to_str(stream_id) if stream_id else None,
                "state": self.stream_state(), "stateVersion": self.state_version, "timestamp": self.clock.wall_ms(),
                "lastFrameSequence": job.last_frame_seq if job else -1, "playback": self.playback.public(),
                "transmission": "ENABLED" if job and job.active else "DISABLED", "presence": self.presence,
                "inputType": job.spec.type if job else None, "sourceRevision": job.spec.revision if job else None,
                "reason": job.error if job else None}

    def publish(self) -> None:
        """Pushes the effective state to every /events subscriber when it (or its cause) changed."""
        job = self.job
        state = self.stream_state()
        key = (state, job.job_id if job else None, job.error if job else None, self.playback.playing,
               self.playback.ended, self.presence)
        if key == self._published:
            return
        previous = self._published
        self._published = key
        self.state_version = self.versions.next()
        kind = event_type(state, bool(job and job.played))
        if state == "PLAYING" and job is not None:
            job.played = True
        if previous is not None and previous[0] == state and kind != "CAMERA_STATE":
            kind = "CAMERA_STATE"
        event = self.state_event(kind)
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                self._subscribers.discard(queue)
        log.info("camera %s state %s v%d (%s)", self.short_id, state, self.state_version, kind)

    def status(self) -> dict:
        job = self.job.public() if self.job else dict(IDLE_JOB)
        return {"cameraId": self.camera_id, "registration": self.enrollment.public_state(),
                "enrollError": self.runner.error, **job, "state": self.stream_state(),
                "stateVersion": self.state_version, "presence": self.presence, "playback": self.playback.public(),
                "process": process_usage(), "crypto": cryptostats.snapshot()}

    # ------------------------------------------------------------------ transmission
    async def start_job(self, spec: InputSpec) -> SendJob:
        async with self._job_lock:
            if self.enrollment.state().get("status") != "ACTIVE" or self.enrollment.identity() is None:
                raise ApiError(409, "NOT_ENROLLED", "camera has no active certificate")
            if self.job is not None and self.job.active:
                if self.job.send_state != "ENDED":
                    raise ApiError(409, "STREAMING", "stop the current input first")
                await self.job.stop()
            if spec.type == "MP4":
                self.playback.configure(spec.revision, spec.duration, spec.loop)
            else:
                self.playback.configure(spec.revision, None, False)
                self.playback.set(True, 0.0)
            if self.presence == "GONE":
                # An explicit start (e.g. from the NVR dashboard) does not wait for a closed Camera dashboard.
                self.presence = "UNKNOWN"
            self.job = SendJob(self, spec)
            self.job.start()
            self.publish()
            return self.job

    async def stop_job(self, revision: int | None) -> str:
        async with self._job_lock:
            if self.job is None:
                return "IDLE"
            if revision is not None and revision != self.job.spec.revision:
                raise ApiError(409, "REVISION_MISMATCH", "a different input revision is active")
            await self.job.stop()
            return self.job.send_state

    def playback_command(self, body: dict) -> dict:
        """The source player changed (Camera dashboard), or an operator paused/resumed from the NVR dashboard."""
        action = body.get("action")
        if action not in ACTIONS:
            raise ApiError(422, "INVALID_INPUT", f"action must be one of {list(ACTIONS)}")
        position = parse_position(body.get("positionSec"))
        revision = body.get("sourceRevision")
        if revision is not None and (type(revision) is not int or revision < 0):
            raise ApiError(422, "INVALID_INPUT", "sourceRevision must be a non-negative integer")
        job = self.job if self.job is not None and self.job.active else None
        if job is not None and job.spec.type == "YOUTUBE":
            self._youtube_command(job, action)
            return self.status()
        playback = self.playback
        if revision is not None and (job is None or job.spec.revision == revision):
            loop = body.get("loop")
            duration = parse_position(body.get("durationSec"), "durationSec")
            playback.configure(revision, duration if duration is not None else playback.duration,
                               loop if type(loop) is bool else playback.loop)
        elif revision is not None:
            raise ApiError(409, "REVISION_MISMATCH", "a different input revision is being sent")
        interrupt: str | None = None
        if action == "pause":
            if playback.playing:
                playback.set(False, position)
                interrupt = "PAUSED"
            elif position is not None:
                playback.set(False, position, ended=playback.ended and position >= (playback.duration or 0))
        elif action == "play":
            if not playback.playing or playback.ended:
                start = position if position is not None else (0.0 if playback.ended else None)
                playback.set(True, start)
                if playback.at_end():
                    playback.set(True, 0.0)
            elif position is not None and playback.distance(position) > SEEK_TOLERANCE_S:
                playback.set(True, position)
                interrupt = "SEEK"
        elif action == "seek":
            if position is None:
                raise ApiError(422, "INVALID_INPUT", "seek needs positionSec")
            if playback.distance(position) > SEEK_TOLERANCE_S or playback.ended:
                playing = playback.playing and not playback.ended
                playback.set(playing, position)
                interrupt = "SEEK" if playing else None
        else:
            if not playback.ended:
                playback.set(False, playback.duration or position, ended=True)
                interrupt = "ENDED"
        if job is not None:
            if interrupt:
                job.interrupt(interrupt)
            else:
                job.wake()
        self.publish()
        return self.status()

    def _youtube_command(self, job: SendJob, action: str) -> None:
        """NVR-side pause/play of a tab capture: stop sending now, and ask the dashboard to pause/play its player."""
        capture = job.capture
        assert capture is not None
        if action == "pause" and not capture.paused:
            self.capture_control(job, "pause")
            self._spawn(capture.send_control("pause"))
        elif action == "play" and capture.paused:
            self._spawn(capture.send_control("play"))

    def _spawn(self, coroutine) -> None:
        task = asyncio.create_task(coroutine)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    def capture_control(self, job: SendJob, action: str) -> None:
        """Player state from the Camera dashboard: a paused/ended player ends the stream; resume starts a new one."""
        capture = job.capture
        assert capture is not None
        if action == "resume":
            capture.resume()
            self.playback.set(True, 0.0)
            job.wake()
        elif not capture.paused or (action == "ended") != self.playback.ended:
            capture.pause()
            self.playback.set(False, 0.0, ended=action == "ended")
            job.interrupt("ENDED" if action == "ended" else "PAUSED")
        self.publish()

    def set_presence(self, present: bool) -> dict:
        """Camera dashboard opened/closed (demo mode): a closed dashboard stops transmission until it returns."""
        self.presence = "PRESENT" if present else "GONE"
        job = self.job if self.job is not None and self.job.active else None
        if job is not None:
            if present:
                job.wake()
            else:
                job.interrupt("DISCONNECTED")
        self.publish()
        return self.status()

    async def decommission(self) -> dict:
        if self.job is not None:
            await self.job.stop()
        try:
            return await self.enrollment.decommission("camera removed")
        except EnrollmentError as exc:
            raise ApiError(503 if exc.code in ("SECURITY_UNREACHABLE", "DECOMMISSION_PENDING") else 409,
                           exc.code, str(exc), retryable=True) from exc

    # ------------------------------------------------------------------ Unix socket API
    def ui_app(self) -> web.Application:
        app = web.Application(middlewares=[error_middleware, roles_middleware(OPERATOR_ROLES)],
                              client_max_size=MAX_BODY_BYTES)

        async def health(_request: web.Request) -> web.Response:
            return json_response({"status": "ok", "pid": os.getpid(), "cameraId": self.camera_id})

        async def status(_request: web.Request) -> web.Response:
            return json_response(self.status())

        async def enroll(_request: web.Request) -> web.Response:
            try:
                state = await self.enrollment.request()
            except EnrollmentError as exc:
                raise ApiError(503 if exc.code == "SECURITY_UNREACHABLE" else 409, exc.code, str(exc)) from exc
            self.runner.wake()
            return json_response({"registration": state}, 202)

        async def start(request: web.Request) -> web.Response:
            spec = parse_input(await read_json(request), self.paths.assets_dir)
            job = await self.start_job(spec)
            return json_response({"jobId": job.job_id, "sendState": job.send_state, "state": self.stream_state(),
                                  "stateVersion": self.state_version}, 202)

        async def stop(request: web.Request) -> web.Response:
            body = await read_json(request) if request.can_read_body else {}
            revision = body.get("sourceRevision")
            send_state = await self.stop_job(revision if type(revision) is int else None)
            return json_response({"sendState": send_state, "state": self.stream_state(),
                                  "stateVersion": self.state_version})

        async def playback(request: web.Request) -> web.Response:
            return json_response(self.playback_command(await read_json(request)))

        async def presence(request: web.Request) -> web.Response:
            body = await read_json(request)
            if type(body.get("present")) is not bool:
                raise ApiError(422, "INVALID_INPUT", "present must be a boolean")
            return json_response(self.set_presence(body["present"]))

        async def decommission(_request: web.Request) -> web.Response:
            return json_response(await self.decommission())

        async def events(request: web.Request) -> web.WebSocketResponse:
            """Effective-state changes for the gateway, starting with the current state (never key material)."""
            socket = web.WebSocketResponse(heartbeat=20)
            await socket.prepare(request)
            queue: asyncio.Queue = asyncio.Queue(EVENT_QUEUE)
            self._subscribers.add(queue)

            async def sender() -> None:
                await socket.send_json(self.state_event("CAMERA_STATE"))
                while True:
                    await socket.send_json(await queue.get())

            async def receiver() -> None:
                async for _ in socket:
                    pass

            tasks = [asyncio.create_task(sender()), asyncio.create_task(receiver())]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                self._subscribers.discard(queue)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                if not socket.closed:
                    await socket.close()
            return socket

        async def capture(request: web.Request) -> web.WebSocketResponse:
            """WebM bytes relayed by the gateway after it validated the capture session (FR-02 step 5).

            Text messages are player state from the Camera dashboard: {"type": "pause" | "resume" | "ended"}.
            """
            job = self.job
            if job is None or job.capture is None or not job.active or job.send_state in TERMINAL_STATES:
                raise ApiError(409, "NO_CAPTURE_JOB", "start a YouTube input before connecting the capture")
            socket = web.WebSocketResponse(heartbeat=20, max_msg_size=CAPTURE_MAX_MESSAGE)
            job.capture.attach(socket)
            await socket.prepare(request)
            try:
                async for message in socket:
                    if message.type == aiohttp.WSMsgType.BINARY:
                        if not await job.capture.put(message.data):
                            break
                    elif message.type == aiohttp.WSMsgType.TEXT:
                        action = parse_capture_control(message.data)
                        if action is None:
                            break
                        self.capture_control(job, action)
                    else:
                        break
            finally:
                job.capture.finish("share ended")
                if not socket.closed:
                    await socket.close()
            return socket

        app.router.add_get("/health", health)
        app.router.add_get("/status", status)
        app.router.add_post("/enroll", enroll)
        app.router.add_post("/start", start)
        app.router.add_post("/stop", stop)
        app.router.add_post("/playback", playback)
        app.router.add_post("/presence", presence)
        app.router.add_post("/decommission", decommission)
        app.router.add_get("/events", events)
        app.router.add_get("/capture", capture)
        return app


def parse_capture_control(raw: str) -> str | None:
    if len(raw) > 200:
        return None
    try:
        message = json.loads(raw)
    except ValueError:
        return None
    action = message.get("type") if isinstance(message, dict) else None
    return action if action in CAPTURE_CONTROLS else None
