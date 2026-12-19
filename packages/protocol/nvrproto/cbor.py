"""Deterministic CBOR (RFC 8949 §4.2) restricted to uint / bstr / tstr / array.

Decoding re-encodes the value and rejects input that differs byte-for-byte, which
rejects non-shortest integers and lengths, indefinite lengths, tags, floats, maps
and trailing bytes.
"""

from __future__ import annotations

from typing import Any

import cbor2

MAX_MESSAGE_BYTES = 8 * 1024 * 1024
UINT64_MAX = (1 << 64) - 1
MAX_DEPTH = 6


class CborError(ValueError):
    pass


def _normalise(obj: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise CborError("nesting too deep")
    kind = type(obj)
    if kind is int:
        if not 0 <= obj <= UINT64_MAX:
            raise CborError("integer out of uint64 range")
        return obj
    if kind is bytes or kind is str:
        return obj
    if kind is bytearray or kind is memoryview:
        return bytes(obj)
    if kind is list or kind is tuple:
        return [_normalise(item, depth + 1) for item in obj]
    raise CborError(f"unsupported CBOR type {kind.__name__}")


def enc(obj: Any) -> bytes:
    data = cbor2.dumps(_normalise(obj), canonical=True)
    if len(data) > MAX_MESSAGE_BYTES:
        raise CborError("message too large")
    return data


def dec(data: bytes) -> list:
    if not isinstance(data, (bytes, bytearray)):
        raise CborError("expected bytes")
    if len(data) > MAX_MESSAGE_BYTES:
        raise CborError("message too large")
    try:
        obj = cbor2.loads(bytes(data))
    except Exception as exc:  # cbor2 raises several decoder error types
        raise CborError("malformed CBOR") from exc
    if type(obj) is not list:
        raise CborError("top-level value must be an array")
    normalised = _normalise(obj)
    if cbor2.dumps(normalised, canonical=True) != bytes(data):
        raise CborError("non-canonical CBOR encoding")
    return normalised


def bstr_header(length: int) -> bytes:
    """Deterministic CBOR header for a byte string of the given length."""
    if length < 24:
        return bytes([0x40 | length])
    if length < 0x100:
        return bytes([0x58, length])
    if length < 0x10000:
        return bytes([0x59]) + length.to_bytes(2, "big")
    if length < 0x100000000:
        return bytes([0x5A]) + length.to_bytes(4, "big")
    return bytes([0x5B]) + length.to_bytes(8, "big")
