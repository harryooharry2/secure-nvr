"""16-byte UUID helpers (wire format) and string conversions (API format)."""

from __future__ import annotations

import uuid


def new_uuid() -> bytes:
    return uuid.uuid4().bytes


def new_uuid_str() -> str:
    return str(uuid.uuid4())


def to_bytes(value: str) -> bytes:
    return uuid.UUID(value).bytes


def to_str(value: bytes) -> str:
    if len(value) != 16:
        raise ValueError("UUID must be 16 bytes")
    return str(uuid.UUID(bytes=value))


def is_uuid(value: object) -> bool:
    """True only for the canonical lowercase hyphenated form, so one principal has one spelling."""
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def short(value: str | bytes) -> str:
    text = to_str(value) if isinstance(value, bytes) else value
    return text[:8]
