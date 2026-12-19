"""Verified live video frames for the browser (API_CONTRACTS §1.8).

One binary WebSocket message = uint32be(headerLen) || JSON header || fMP4 bytes.
Only fragments that passed P2 (NVR view) or TESLA+HMAC+GCM (Manager view) are framed.
"""

from __future__ import annotations

import json
import struct

MAX_HEADER_BYTES = 4096


def encode(header: dict, data: bytes) -> bytes:
    raw = json.dumps(header, separators=(",", ":")).encode()
    return struct.pack(">I", len(raw)) + raw + data


def decode(message: bytes) -> tuple[dict, bytes]:
    if len(message) < 4:
        raise ValueError("frame too short")
    length = struct.unpack_from(">I", message)[0]
    if length > MAX_HEADER_BYTES or 4 + length > len(message):
        raise ValueError("bad frame header length")
    return json.loads(message[4:4 + length]), message[4 + length:]


def display_samples(text: str) -> list[float]:
    """Browser -> server text message `{type:"display", samples:[ms…]}` (latency only; bounded, numeric)."""
    try:
        message = json.loads(text)
    except ValueError:
        return []
    if not isinstance(message, dict) or message.get("type") != "display":
        return []
    samples = message.get("samples")
    if not isinstance(samples, list):
        return []
    return [float(v) for v in samples[:64] if isinstance(v, (int, float)) and 0 <= v < 60_000]
