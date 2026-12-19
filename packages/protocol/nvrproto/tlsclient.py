"""HTTPS/WSS client that pins the peer's Secure NVR identity, not just the CA chain.

All local server certificates carry the same 127.0.0.1 SAN, so hostname verification alone
cannot tell Security from the NVR. The connector checks the identity URI (role and, when
known, principal id) of every new TLS connection before any request bytes are sent;
pooled connections are reused only after that check.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import aiohttp

from .pki import CertIdentity
from .tlsctx import client_context, peer_identity


class PeerIdentityError(Exception):
    """The TLS peer is CA-issued but is not the service we meant to reach."""


def check_peer(ssl_object, expected_role: str, expected_id: str | None) -> CertIdentity:
    identity = peer_identity(ssl_object)
    if identity is None or identity.role != expected_role or (
            expected_id is not None and identity.principal_id != expected_id):
        raise PeerIdentityError(f"peer is not the expected {expected_role}")
    return identity


class PinnedConnector(aiohttp.TCPConnector):
    def __init__(self, expected_role: str, expected_id: str | None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.expected_role = expected_role
        self.expected_id = expected_id

    async def _create_connection(self, req, traces, timeout):
        proto = await super()._create_connection(req, traces, timeout)
        transport = proto.transport
        try:
            check_peer(transport.get_extra_info("ssl_object") if transport else None, self.expected_role,
                       self.expected_id)
        except PeerIdentityError:
            proto.close()
            raise
        return proto


class TlsClient:
    def __init__(self, ca_pem: bytes, expected_role: str, expected_id: str | None = None,
                 cert_pem: bytes | None = None, private_key=None, tmp_dir: Path | None = None) -> None:
        self.expected_role = expected_role
        self.expected_id = expected_id
        self.ssl = client_context(ca_pem, cert_pem, private_key, tmp_dir)
        self._session: aiohttp.ClientSession | None = None

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = PinnedConnector(self.expected_role, self.expected_id, ssl=self.ssl, limit=16)
            self._session = aiohttp.ClientSession(connector=connector)
        return self._session

    async def request(self, method: str, url: str, body: Any = None, headers: dict[str, str] | None = None,
                      timeout_s: float = 10.0) -> tuple[int, Any]:
        """Returns (status, decoded JSON or None). Network errors propagate as aiohttp/OSError."""
        data = None if body is None else json.dumps(body)
        send_headers = {"Content-Type": "application/json", **(headers or {})}
        async with self._client().request(method, url, data=data, headers=send_headers,
                                          timeout=aiohttp.ClientTimeout(total=timeout_s)) as response:
            raw = await response.read()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return response.status, payload

    async def ws_connect(self, url: str, **kwargs) -> aiohttp.ClientWebSocketResponse:
        return await self._client().ws_connect(url, **kwargs)

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None
