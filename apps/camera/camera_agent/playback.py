"""Camera stream state (v1.1): source playback, transmission and dashboard presence, kept apart.

Frames leave the camera only while every condition holds: enrolled, connected to the NVR, an
input is selected, the input is PLAYING, transmission is enabled and (demo mode) the Camera
dashboard is still open. The effective state is derived from those facts, never stored on its
own, and every change gets a strictly increasing stateVersion.
"""

from __future__ import annotations

import time
from typing import Callable

STATES = ("IDLE", "READY", "PLAYING", "PAUSED", "STOPPED", "ENDED", "DISCONNECTED", "ERROR")
ACTIONS = ("play", "pause", "seek", "ended")
SEEK_TOLERANCE_S = 1.0
END_MARGIN_S = 0.3

EVENT_FOR_STATE = {
    "PAUSED": "CAMERA_STREAM_PAUSED",
    "STOPPED": "CAMERA_STREAM_STOPPED",
    "ENDED": "CAMERA_STREAM_ENDED",
    "DISCONNECTED": "CAMERA_DISCONNECTED",
    "ERROR": "CAMERA_STREAM_ERROR",
}
HELD_JOB_STATES = ("PAUSED", "ENDED", "DISCONNECTED")


class PlaybackClock:
    """Where the source player is (seconds) and whether it plays; an MP4 encoder pass starts here."""

    def __init__(self, now: Callable[[], float] = time.monotonic) -> None:
        self._now = now
        self.playing = True
        self.ended = False
        self.duration: float | None = None
        self.loop = True
        self.revision: int | None = None
        self._position = 0.0
        self._since = now()

    def position(self) -> float:
        elapsed = self._now() - self._since if self.playing else 0.0
        position = self._position + elapsed
        if self.duration:
            position = position % self.duration if self.loop else min(position, self.duration)
        return max(0.0, position)

    def set(self, playing: bool, position: float | None = None, ended: bool = False) -> None:
        current = self.position() if position is None else max(0.0, position)
        if self.duration:
            current = min(current, self.duration)
        self._position, self._since = current, self._now()
        self.playing, self.ended = playing, ended

    def configure(self, revision: int, duration: float | None, loop: bool) -> None:
        """A different input revision starts from the beginning, playing; the same one keeps its position."""
        if revision != self.revision:
            self.revision = revision
            self._position, self._since = 0.0, self._now()
            self.playing, self.ended = True, False
        self.duration = duration if duration and duration > 0 else None
        self.loop = loop

    def start_position(self) -> float:
        """Encoder start point; a position in the last END_MARGIN_S wraps (loop) or counts as the end."""
        position = self.position()
        if self.duration and position >= self.duration - END_MARGIN_S:
            return 0.0
        return position

    def at_end(self) -> bool:
        return bool(self.duration) and not self.loop and self.position() >= self.duration - END_MARGIN_S

    def distance(self, position: float) -> float:
        gap = abs(self.position() - position)
        if self.duration and self.loop:
            gap = min(gap, abs(self.duration - gap))
        return gap

    def public(self) -> dict:
        return {"playing": self.playing, "ended": self.ended, "positionSec": round(self.position(), 3),
                "durationSec": self.duration, "loop": self.loop, "sourceRevision": self.revision}


def effective_state(job_state: str | None, link_up: bool, presence_gone: bool, link_error: str | None) -> str:
    """Stream state shown to every dashboard, from the send job's phase and the agent's facts."""
    if job_state is None:
        return "IDLE"
    if job_state == "STOPPED":
        return "STOPPED"
    if job_state in ("SOURCE_ERROR", "ERROR"):
        return "ERROR"
    if job_state == "ENDED":
        return "ENDED"
    if job_state == "DISCONNECTED" or presence_gone:
        return "DISCONNECTED"
    if job_state == "PAUSED":
        return "PAUSED"
    if job_state == "STREAMING":
        return "PLAYING"
    return "DISCONNECTED" if not link_up and link_error else "READY"


def event_type(state: str, played_before: bool) -> str:
    if state == "PLAYING":
        return "CAMERA_STREAM_RESUMED" if played_before else "CAMERA_STREAM_STARTED"
    return EVENT_FOR_STATE.get(state, "CAMERA_STATE")


class StateVersions:
    """Strictly increasing; seeded from the wall clock so versions keep growing across agent restarts."""

    def __init__(self, wall_ms: Callable[[], int]) -> None:
        self._wall_ms = wall_ms
        self.value = wall_ms()

    def next(self) -> int:
        self.value = max(self.value + 1, self._wall_ms())
        return self.value
