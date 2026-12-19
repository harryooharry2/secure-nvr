"""Camera input sources (FR-00/01/02): MP4 assets, YouTube URLs and tab-capture sessions.

The server never fetches a YouTube URL; it only extracts and validates the 11-character
video id for the dedicated player tab. Capture sessions live in memory only and are bound
to (camera, account, browser session).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from nvrproto.db import Database
from nvrproto.errors import ApiError

from .util import utc_now

MAX_UPLOAD_BYTES = 1 << 30
VIDEO_ID = re.compile(r"[A-Za-z0-9_-]{11}")
YOUTUBE_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com"}
MP4_FORMATS = {"mov", "mp4", "m4a", "3gp", "3g2", "mj2"}
CAPTURE_TTL_S = 10 * 60
PROBE_TIMEOUT_S = 30


def parse_youtube_url(url: object) -> str:
    """Returns the video id of a YouTube watch / live / youtu.be URL, else raises INVALID_URL."""
    def reject(reason: str) -> ApiError:
        return ApiError(422, "INVALID_URL", f"unsupported YouTube URL: {reason}")

    if not isinstance(url, str) or len(url) > 2048 or any(c.isspace() for c in url):
        raise reject("not a URL")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise reject("https is required")
    if parts.username or parts.password or parts.port not in (None, 443):
        raise reject("credentials or ports are not allowed")
    host = (parts.hostname or "").lower()
    path = parts.path
    video_id = None
    if host in YOUTUBE_HOSTS:
        if path == "/watch":
            values = parse_qs(parts.query, strict_parsing=False).get("v", [])
            video_id = values[0] if len(values) == 1 else None
        elif path.startswith("/live/"):
            video_id = path[len("/live/"):].rstrip("/")
    elif host == "youtu.be":
        video_id = path[1:]
    else:
        raise reject("host must be youtube.com or youtu.be")
    if video_id is None or not VIDEO_ID.fullmatch(video_id):
        raise reject("missing or malformed video id")
    return video_id


@dataclass
class CaptureSession:
    capture_id_hash: str
    camera_id: str
    username: str
    session_hash: str
    handle: str
    video_id: str
    source_revision: int
    expires_at: float
    started: bool = False
    connected: bool = False


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class CaptureSessions:
    def __init__(self) -> None:
        self._by_camera: dict[str, CaptureSession] = {}

    def issue(self, camera_id: str, username: str, session_token_hash: str, video_id: str,
              source_revision: int) -> tuple[str, CaptureSession]:
        capture_id = secrets.token_urlsafe(32)
        session = CaptureSession(_hash(capture_id), camera_id, username, session_token_hash,
                                 secrets.token_urlsafe(16), video_id, source_revision,
                                 time.time() + CAPTURE_TTL_S)
        self._by_camera[camera_id] = session  # replaces (invalidates) the previous session
        return capture_id, session

    def by_handle(self, handle: str) -> CaptureSession | None:
        for session in self._by_camera.values():
            if secrets.compare_digest(session.handle, handle) and session.expires_at > time.time():
                return session
        return None

    def validate(self, camera_id: str, capture_id: str | None, username: str, session_token_hash: str,
                 source_revision: int | None = None) -> CaptureSession:
        session = self._by_camera.get(camera_id)
        if (capture_id is None or session is None or session.expires_at <= time.time()
                or not secrets.compare_digest(session.capture_id_hash, _hash(capture_id))
                or session.username != username or session.session_hash != session_token_hash
                or (source_revision is not None and session.source_revision != source_revision)):
            raise ApiError(403, "CAPTURE_REJECTED", "capture session is not valid for this camera and session")
        return session

    def discard(self, camera_id: str) -> None:
        self._by_camera.pop(camera_id, None)

    def retire(self, camera_id: str, session: CaptureSession) -> None:
        """Ends a used session; a newer session issued for the camera in the meantime stays valid."""
        if self._by_camera.get(camera_id) is session:
            del self._by_camera[camera_id]


class SourceService:
    def __init__(self, db: Database, assets_dir: Path, tmp_dir: Path) -> None:
        self.db = db
        self.assets_dir = assets_dir
        self.tmp_dir = tmp_dir

    # ------------------------------------------------------------------ sources
    def source(self, camera_id: str) -> dict:
        row = self.db.one("SELECT * FROM camera_sources WHERE camera_id = ?", (camera_id,))
        if row is None:
            raise ApiError(404, "NOT_FOUND", "unknown camera")
        asset = self.asset(camera_id, row["asset_id"]) if row["asset_id"] else None
        state = "UNCONFIGURED" if row["type"] is None else "READY"
        return {"revision": row["revision"], "type": row["type"], "assetId": row["asset_id"],
                "loop": None if row["loop"] is None else bool(row["loop"]), "videoId": row["video_id"],
                "asset": asset, "state": state}

    def set_source(self, camera_id: str, body: dict, streaming: bool) -> dict:
        if not isinstance(body, dict):
            raise ApiError(422, "INVALID_INPUT", "expected a JSON object")
        kind = body.get("type")
        revision = body.get("revision")
        if kind == "MP4":
            allowed = {"revision", "type", "assetId", "loop"}
        elif kind == "YOUTUBE":
            allowed = {"revision", "type", "youtubeUrl"}
        else:
            raise ApiError(422, "UNSUPPORTED_TYPE", "type must be MP4 or YOUTUBE")
        extra = set(body) - allowed
        if extra:
            raise ApiError(422, "MIXED_FIELDS", f"fields not allowed for {kind}: {sorted(extra)}")
        if type(revision) is not int:
            raise ApiError(422, "INVALID_INPUT", "revision must be an integer")
        current = self.source(camera_id)
        if revision != current["revision"]:
            raise ApiError(409, "REVISION_CONFLICT", f"source revision is {current['revision']}")
        if kind == "MP4":
            asset_id = body.get("assetId")
            loop = body.get("loop", True)
            if not isinstance(asset_id, str) or self.asset(camera_id, asset_id) is None:
                raise ApiError(422, "UNKNOWN_ASSET", "assetId does not belong to this camera")
            if type(loop) is not bool:
                raise ApiError(422, "INVALID_INPUT", "loop must be a boolean")
            values = ("MP4", asset_id, int(loop), None)
        else:
            values = ("YOUTUBE", None, None, parse_youtube_url(body.get("youtubeUrl")))
        # Invalid input is reported first; a valid change while sending needs an explicit stop.
        if streaming:
            raise ApiError(409, "STREAMING", "stop sending before changing the input")
        with self.db.tx() as conn:
            updated = conn.execute(
                "UPDATE camera_sources SET revision = revision + 1, type = ?, asset_id = ?, loop = ?, video_id = ?, "
                "updated_at = ? WHERE camera_id = ? AND revision = ?", (*values, utc_now(), camera_id, revision))
            if updated.rowcount != 1:
                raise ApiError(409, "REVISION_CONFLICT", "source changed concurrently")
        result = self.source(camera_id)
        return {"sourceRevision": result["revision"], "sourceState": result["state"], "type": result["type"],
                "assetId": result["assetId"], "videoId": result["videoId"], "loop": result["loop"]}

    def remove_camera(self, camera_id: str) -> None:
        for row in self.db.query("SELECT stored_name FROM assets WHERE camera_id = ?", (camera_id,)):
            (self.assets_dir / row["stored_name"]).unlink(missing_ok=True)
        with self.db.tx() as conn:
            conn.execute("DELETE FROM assets WHERE camera_id = ?", (camera_id,))
            conn.execute("DELETE FROM camera_sources WHERE camera_id = ?", (camera_id,))

    # ------------------------------------------------------------------ assets
    def asset(self, camera_id: str, asset_id: str) -> dict | None:
        row = self.db.one("SELECT * FROM assets WHERE asset_id = ? AND camera_id = ?", (asset_id, camera_id))
        if row is None:
            return None
        return {"assetId": row["asset_id"], "fileName": row["original_name"], "sizeBytes": row["size_bytes"],
                "durationSec": row["duration_sec"], "width": row["width"], "height": row["height"],
                "codec": row["codec"]}

    def find_asset(self, camera_id: str, original_name: str, size: int) -> dict | None:
        row = self.db.one("SELECT asset_id FROM assets WHERE camera_id = ? AND original_name = ? AND size_bytes = ? "
                          "ORDER BY created_at DESC LIMIT 1", (camera_id, original_name, size))
        return self.asset(camera_id, row["asset_id"]) if row else None

    def asset_path(self, camera_id: str, asset_id: str) -> Path:
        row = self.db.one("SELECT stored_name FROM assets WHERE asset_id = ? AND camera_id = ?",
                          (asset_id, camera_id))
        if row is None:
            raise ApiError(404, "NOT_FOUND", "unknown asset")
        return self.assets_dir / row["stored_name"]

    def new_upload_path(self) -> Path:
        self.tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        return self.tmp_dir / f"upload-{secrets.token_hex(16)}"

    async def store_upload(self, camera_id: str, original_name: str, tmp_path: Path, size: int) -> dict:
        try:
            info = await probe_mp4(tmp_path)
            asset_id = str(uuid.uuid4())
            stored_name = f"{asset_id}.mp4"
            self.assets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            final = self.assets_dir / stored_name
            os.replace(tmp_path, final)
            os.chmod(final, 0o600)
        finally:
            tmp_path.unlink(missing_ok=True)
        safe_name = os.path.basename(original_name or "upload.mp4")[:200]
        self.db.execute(
            "INSERT INTO assets (asset_id, camera_id, stored_name, original_name, size_bytes, duration_sec, width, "
            "height, codec, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (asset_id, camera_id, stored_name, safe_name, size, info["durationSec"], info["width"], info["height"],
             info["codec"], utc_now()))
        return {"assetId": asset_id, "fileName": safe_name, **info}


async def _run(*argv: str) -> tuple[int, bytes, bytes]:
    process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL,
                                                   stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), PROBE_TIMEOUT_S)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise ApiError(422, "INVALID_MEDIA", "media inspection timed out")
    return process.returncode or 0, stdout, stderr


async def probe_mp4(path: Path) -> dict:
    """ffprobe container/stream check, a read of every video packet (truncation, corrupt packets) and a real
    decode of the first video frame."""
    ffprobe, ffmpeg = shutil.which("ffprobe"), shutil.which("ffmpeg")
    if ffprobe is None or ffmpeg is None:
        raise ApiError(503, "FFMPEG_MISSING", "ffmpeg/ffprobe not installed", retryable=True)
    code, out, _ = await _run(ffprobe, "-v", "error", "-protocol_whitelist", "file", "-print_format", "json",
                              "-show_format", "-show_streams", str(path))
    if code != 0:
        raise ApiError(422, "INVALID_MEDIA", "file is not a readable media container")
    data = json.loads(out or b"{}")
    formats = set((data.get("format", {}).get("format_name") or "").split(","))
    if not formats & MP4_FORMATS:
        raise ApiError(422, "INVALID_MEDIA", "file is not an MP4 container")
    video = next((s for s in data.get("streams", []) if s.get("codec_type") == "video"), None)
    if video is None:
        raise ApiError(422, "INVALID_MEDIA", "file has no video track")
    code, _, _ = await _run(ffmpeg, "-v", "error", "-xerror", "-nostdin", "-protocol_whitelist", "file",
                            "-i", str(path), "-map", "0:v:0", "-c", "copy", "-f", "null", "-")
    if code != 0:
        raise ApiError(422, "INVALID_MEDIA", "file is truncated or has corrupt video packets")
    code, _, _ = await _run(ffmpeg, "-v", "error", "-xerror", "-nostdin", "-protocol_whitelist", "file",
                            "-i", str(path),
                            "-map", "0:v:0", "-frames:v", "1", "-f", "null", "-")
    if code != 0:
        raise ApiError(422, "INVALID_MEDIA", "first video frame could not be decoded")
    duration = data.get("format", {}).get("duration")
    return {"durationSec": round(float(duration), 3) if duration else None, "width": video.get("width"),
            "height": video.get("height"), "codec": video.get("codec_name")}
