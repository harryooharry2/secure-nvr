"""HTTP and WebSocket clients for backend services on 0600 Unix sockets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import aiohttp

from nvrproto.config import Paths, camera_socket_name, manager_socket_name
from nvrproto.errors import ApiError

BASE_URL = "http://localhost"


def identity_headers(username: str, roles, manager_id: str | None) -> dict[str, str]:
    return {"X-NVR-User": username, "X-NVR-Roles": ",".join(sorted(roles)), "X-NVR-Manager-Id": manager_id or ""}


class UnixBackend:
    def __init__(self, name: str, path: Path) -> None:
        self.name = name
        self.path = path
        self._session: aiohttp.ClientSession | None = None

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(self.path)))
        return self._session

    async def call(self, method: str, path: str, headers: dict[str, str] | None = None, body: Any = None,
                   timeout_s: float = 10.0) -> tuple[int, Any]:
        """Returns (status, decoded JSON or None). Connection failures become 503."""
        if not self.path.exists():
            raise ApiError(503, "BACKEND_UNAVAILABLE", f"{self.name} is not running", retryable=True)
        try:
            async with self._client().request(
                    method, BASE_URL + path, headers=headers,
                    data=None if body is None else json.dumps(body),
                    timeout=aiohttp.ClientTimeout(total=timeout_s)) as response:
                raw = await response.read()
                payload = json.loads(raw) if raw else None
                return response.status, payload
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise ApiError(503, "BACKEND_UNAVAILABLE", f"{self.name} did not respond", retryable=True) from exc
        except ValueError as exc:
            raise ApiError(502, "BACKEND_PROTOCOL", f"{self.name} sent a reply that is not JSON") from exc

    async def websocket(self, path: str, headers: dict[str, str] | None = None) -> aiohttp.ClientWebSocketResponse:
        if not self.path.exists():
            raise ApiError(503, "BACKEND_UNAVAILABLE", f"{self.name} is not running", retryable=True)
        try:
            return await self._client().ws_connect(BASE_URL + path, headers=headers, heartbeat=20,
                                                   max_msg_size=16 * 1024 * 1024)
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise ApiError(503, "BACKEND_UNAVAILABLE", f"{self.name} refused the stream", retryable=True) from exc

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()


class Backends:
    def __init__(self, paths: Paths) -> None:
        self.paths = paths
        self._cache: dict[str, UnixBackend] = {}

    def _get(self, name: str, socket_name: str) -> UnixBackend:
        backend = self._cache.get(name)
        if backend is None:
            backend = self._cache[name] = UnixBackend(name, self.paths.socket(socket_name))
        return backend

    @property
    def security(self) -> UnixBackend:
        return self._get("security", "security-ui")

    @property
    def nvr(self) -> UnixBackend:
        return self._get("nvr", "nvr-ui")

    def camera(self, camera_id: str) -> UnixBackend:
        return self._get(f"camera:{camera_id}", camera_socket_name(camera_id))

    def manager(self, manager_id: str) -> UnixBackend:
        return self._get(f"manager:{manager_id}", manager_socket_name(manager_id))

    async def forget(self, name: str) -> None:
        backend = self._cache.pop(name, None)
        if backend is not None:
            await backend.close()

    async def close(self) -> None:
        for backend in self._cache.values():
            await backend.close()
        self._cache.clear()
