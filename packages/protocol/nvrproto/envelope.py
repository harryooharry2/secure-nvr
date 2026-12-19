"""Wire messages for /v1/ingest (P2) and /v1/view (P3/P4).

Every message is one deterministic CBOR array. Control messages start with an
upper-case text constant; the P2 data message is `[U, ctUp]`.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import PROTOCOL_VERSION, SUITE
from .aead import TAG_BYTES, OpeningKey, SealingKey
from .cbor import UINT64_MAX, dec, enc
from .tesla import media_tag

KIND_INIT = 0
KIND_MEDIA = 1
MAX_TEXT = 256


class MessageError(ValueError):
    pass


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise MessageError(message)


def _check_field(kind: str, value) -> None:
    if kind == "u64":
        _check(type(value) is int and 0 <= value <= UINT64_MAX, "expected uint64")
    elif kind == "uuid":
        _check(type(value) is bytes and len(value) == 16, "expected 16-byte UUID")
    elif kind == "b32":
        _check(type(value) is bytes and len(value) == 32, "expected 32 bytes")
    elif kind == "tstr":
        _check(type(value) is str and len(value) <= MAX_TEXT, "expected short text")
    elif kind == "channels":
        _check(type(value) is list and len(value) <= 64, "expected channel list")
        for entry in value:
            _check(type(entry) is list and len(entry) == 2, "bad channel entry")
            _check_field("uuid", entry[0])
            _check(type(entry[1]) is bytes and len(entry[1]) in (0, 16), "bad stream id")
    else:  # pragma: no cover - schema typo guard
        raise AssertionError(kind)


SCHEMAS: dict[str, tuple[str, ...]] = {
    # /v1/ingest
    "STREAM_OPEN": ("u64", "uuid", "uuid", "uuid"),
    "UPKEY": ("u64", "uuid", "uuid", "uuid", "uuid", "b32", "u64"),
    "UPKEY_ACK": ("u64", "uuid", "uuid", "uuid", "uuid"),
    "UPACK": ("u64", "uuid", "uuid", "uuid", "u64", "u64"),
    "REKEY_UP": ("u64", "uuid", "uuid", "uuid"),
    "STREAM_CLOSE": ("u64", "uuid", "uuid", "uuid", "tstr"),
    "STATUS": ("u64", "uuid", "uuid", "tstr", "tstr"),
    "ERROR": ("u64", "tstr", "tstr"),
    # /v1/view
    "HELLO": ("u64", "u64", "uuid", "uuid", "b32"),
    "BOOT": ("u64", "u64", "uuid", "uuid", "b32", "u64", "u64", "b32", "uuid", "u64", "u64", "u64", "u64",
             "b32", "u64", "b32", "u64", "u64"),
    "KEY_ACK": ("uuid", "uuid", "u64", "uuid", "u64", "b32"),
    "CHANNELS": ("u64", "uuid", "u64", "channels"),
    "DISCLOSE": ("u64", "uuid", "uuid", "u64", "b32"),
    "REKEY": ("u64", "uuid", "uuid", "tstr"),
    "CHANNEL_RESET": ("u64", "uuid", "uuid", "uuid"),
    "INIT_REQ": ("u64", "uuid", "uuid", "uuid"),
    "CHAIN_ALERT": ("u64", "uuid", "uuid", "uuid", "u64"),
    "PAUSE": ("u64", "uuid", "tstr"),
}


def control(name: str, *fields) -> bytes:
    schema = SCHEMAS[name]
    _check(len(fields) == len(schema), f"{name}: wrong field count")
    for kind, value in zip(schema, fields):
        _check_field(kind, value)
    return enc([name, *fields])


def parse(raw: bytes) -> tuple[str, list]:
    """Returns (name, fields). The P2 data message is reported as name "UP"."""
    try:
        message = dec(raw)
    except ValueError as exc:
        raise MessageError(str(exc)) from exc
    _check(len(message) >= 1, "empty message")
    head = message[0]
    if type(head) is list:
        _check(len(message) == 2, "UP data must be [U, ct]")
        return "UP", message
    _check(type(head) is str, "message type must be text")
    if head == "DATA":
        _check(len(message) == 4, "DATA must be [DATA, H, ct, tau]")
        return "DATA", message[1:]
    schema = SCHEMAS.get(head)
    _check(schema is not None, "unknown message type")
    fields = message[1:]
    _check(len(fields) == len(schema), f"{head}: wrong field count")
    for kind, value in zip(schema, fields):
        _check_field(kind, value)
    if head != "KEY_ACK":
        _check(fields[0] == PROTOCOL_VERSION, "unsupported protocol version")
    return head, fields


# ---------------------------------------------------------------- P2 ingest data
@dataclass(frozen=True)
class UpHeader:
    S: bytes
    C: bytes
    stream_id: bytes
    u: bytes
    seq: int
    kind: int
    capture_ms: int
    pts_us: int
    duration_us: int

    def to_list(self) -> list:
        return [PROTOCOL_VERSION, SUITE, "up", self.S, self.C, self.stream_id, self.u, self.seq, self.kind,
                self.capture_ms, self.pts_us, self.duration_us]

    @classmethod
    def from_list(cls, value: list) -> "UpHeader":
        _check(type(value) is list and len(value) == 12, "U must have 12 fields")
        _check(value[0] == PROTOCOL_VERSION and value[1] == SUITE and value[2] == "up", "bad U prefix")
        for index in (3, 4, 5, 6):
            _check_field("uuid", value[index])
        for index in (7, 8, 9, 10, 11):
            _check_field("u64", value[index])
        _check(value[8] in (KIND_INIT, KIND_MEDIA), "bad kind")
        return cls(*value[3:])


def seal_up(key: SealingKey, header: UpHeader, fragment: bytes) -> bytes:
    U = header.to_list()
    ciphertext = key.seal(header.seq, fragment, enc(U))
    return enc([U, ciphertext])


def parse_up(fields: list) -> tuple[UpHeader, bytes, bytes]:
    """Returns (header, ciphertext, aad) for a decoded `[U, ct]` message."""
    _check(len(fields) == 2 and type(fields[1]) is bytes, "bad UP message")
    header = UpHeader.from_list(fields[0])
    _check(len(fields[1]) >= TAG_BYTES, "ciphertext too short")
    return header, fields[1], enc(fields[0])


def open_up(key: OpeningKey, header: UpHeader, ciphertext: bytes, aad: bytes) -> bytes:
    return key.open(header.seq, ciphertext, aad)


# ---------------------------------------------------------------- P4 view data
@dataclass(frozen=True)
class ViewHeader:
    S: bytes
    C: bytes
    stream_id: bytes
    g: int
    e: bytes
    i: int
    q: int
    seq: int
    kind: int
    capture_ms: int
    send_ns: int
    pts_us: int
    duration_us: int

    def to_list(self) -> list:
        return [PROTOCOL_VERSION, SUITE, "view", self.S, self.C, self.stream_id, self.g, self.e, self.i, self.q,
                self.seq, self.kind, self.capture_ms, self.send_ns, self.pts_us, self.duration_us]

    @classmethod
    def from_list(cls, value: list) -> "ViewHeader":
        _check(type(value) is list and len(value) == 16, "H must have 16 fields")
        _check(value[0] == PROTOCOL_VERSION and value[1] == SUITE and value[2] == "view", "bad H prefix")
        for index in (3, 4, 5, 7):
            _check_field("uuid", value[index])
        for index in (6, 8, 9, 10, 11, 12, 13, 14, 15):
            _check_field("u64", value[index])
        _check(value[11] in (KIND_INIT, KIND_MEDIA), "bad kind")
        return cls(*value[3:])


def seal_view(view_key: SealingKey, kmac: bytes, header: ViewHeader, fragment: bytes) -> bytes:
    H = header.to_list()
    ciphertext = view_key.seal(header.q, fragment, enc(H))
    tau = media_tag(kmac, H, ciphertext)
    return enc(["DATA", H, ciphertext, tau])


def parse_data(fields: list) -> tuple[ViewHeader, list, bytes, bytes]:
    _check(len(fields) == 3, "bad DATA message")
    H, ciphertext, tau = fields
    header = ViewHeader.from_list(H)
    _check(type(ciphertext) is bytes and len(ciphertext) >= TAG_BYTES, "ciphertext too short")
    _check(type(tau) is bytes and len(tau) == 32, "tau must be 32 bytes")
    return header, H, ciphertext, tau
