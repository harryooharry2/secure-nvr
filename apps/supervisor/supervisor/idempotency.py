"""Idempotency-Key handling: same key + same body replays the stored response, a different body is 409."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Awaitable, Callable

from nvrproto.db import Database
from nvrproto.errors import ApiError

from .util import now_ms

RETENTION_MS = 24 * 3600 * 1000


@dataclass(frozen=True)
class StoredResponse:
    status: int
    body: object


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def validate_key(key: str | None) -> str:
    if not key:
        raise ApiError(422, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required")
    try:
        return str(uuid.UUID(key))
    except ValueError as exc:
        raise ApiError(422, "IDEMPOTENCY_KEY_INVALID", "Idempotency-Key must be a UUID") from exc


class IdempotencyStore:
    def __init__(self, db: Database) -> None:
        self.db = db
        self._locks: defaultdict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)

    def _lookup(self, scope: str, key: str, digest: str) -> StoredResponse | None:
        row = self.db.one("SELECT body_hash, status, response FROM idempotency WHERE scope = ? AND key = ?",
                          (scope, key))
        if row is None:
            return None
        if row["body_hash"] != digest:
            raise ApiError(409, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used with a different body")
        return StoredResponse(row["status"], json.loads(row["response"]))

    async def run(self, scope: str, key: str | None, body: bytes,
                  handler: Callable[[], Awaitable[tuple[int, object]]]) -> StoredResponse:
        key = validate_key(key)
        digest = body_hash(body)
        lock = self._locks[(scope, key)]
        async with lock:
            stored = self._lookup(scope, key, digest)
            if stored is not None:
                return stored
            status, payload = await handler()
            if status < 500:
                self.db.execute(
                    "INSERT INTO idempotency (scope, key, body_hash, status, response, created_at_ms) "
                    "VALUES (?, ?, ?, ?, ?, ?)", (scope, key, digest, status, json.dumps(payload), now_ms()))
            return StoredResponse(status, payload)

    def purge(self) -> None:
        self.db.execute("DELETE FROM idempotency WHERE created_at_ms < ?", (now_ms() - RETENTION_MS,))
