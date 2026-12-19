"""aiohttp helpers shared by the Security, NVR, Camera and Manager services."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Awaitable, Callable, Iterable

import aiohttp
from aiohttp import web

from . import liveframe
from .errors import ApiError, error_body
from .livequeue import LiveQueue

log = logging.getLogger("nvrproto.web")

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]
MAX_BODY_BYTES = 64 * 1024
USER_KEY = web.RequestKey("user", str)
ROLES_KEY = web.RequestKey("roles", frozenset)


def json_response(payload, status: int = 200) -> web.Response:
    return web.json_response(payload, status=status, dumps=lambda v: json.dumps(v, separators=(",", ":")))


async def read_json(request: web.Request) -> dict:
    if not request.can_read_body:
        return {}
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(422, "INVALID_INPUT", "body must be JSON") from exc
    if not isinstance(body, dict):
        raise ApiError(422, "INVALID_INPUT", "body must be a JSON object")
    return body


@web.middleware
async def error_middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
    try:
        return await handler(request)
    except ApiError as exc:
        return json_response(exc.body(), exc.status)
    except web.HTTPException as exc:
        if exc.status >= 400:
            return json_response(error_body("HTTP_ERROR", exc.reason), exc.status)
        raise
    except Exception:
        log.exception("unhandled error on %s %s", request.method, request.path)
        return json_response(error_body("INTERNAL", "internal error"), 500)


def roles_middleware(allowed: Iterable[str], open_paths: Iterable[str] = ("/health",)):
    """Unix-socket APIs trust the gateway's identity headers (socket is 0600, same user only)."""
    allowed_set, open_set = frozenset(allowed), frozenset(open_paths)

    @web.middleware
    async def middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
        roles = frozenset(filter(None, request.headers.get("X-NVR-Roles", "").split(",")))
        if request.path not in open_set and not roles & allowed_set:
            raise ApiError(403, "FORBIDDEN", "role not permitted for this service")
        request[ROLES_KEY] = roles
        request[USER_KEY] = request.headers.get("X-NVR-User", "unknown")
        return await handler(request)

    return middleware


async def start_unix_site(runner: web.AppRunner, path: Path) -> None:
    path.unlink(missing_ok=True)
    await web.UnixSite(runner, str(path)).start()
    os.chmod(path, 0o600)


async def stream_live(request: web.Request, queue: LiveQueue, header_of: Callable[[object], dict],
                      on_display: Callable[[list[float]], None]) -> web.WebSocketResponse:
    """Sends verified segments from `queue` as live frames; browser text messages carry display latency."""
    ws = web.WebSocketResponse(heartbeat=20)
    await ws.prepare(request)

    async def read_browser() -> None:
        async for message in ws:
            if message.type == aiohttp.WSMsgType.TEXT:
                samples = liveframe.display_samples(message.data)
                if samples:
                    on_display(samples)
        queue.close()

    reader = asyncio.create_task(read_browser())
    try:
        while not ws.closed:
            item = await queue.next()
            if item is None:
                break
            await ws.send_bytes(liveframe.encode(header_of(item), item.data))
    except (ConnectionError, RuntimeError):
        pass
    finally:
        reader.cancel()
        await ws.close()
    return ws
