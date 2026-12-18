"""Framing independent of serialization and the transport."""

from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum
from struct import Struct


PROTOCOL_VERSION = 1
MAX_FRAME_PAYLOAD = 65_536
FILE_CHUNK_BYTES = 49_152
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_RECORD_BYTES = 2048
MAX_TUNNEL_HOPS = 8
MAX_TUNNEL_CHUNK = 16_384
# Canonical DATA map, three encoded keys, bytes(16) ID, uint64 offset
# and the three-byte length prefix of the largest allowed fragment.
MAX_TUNNEL_DATA_PAYLOAD = MAX_TUNNEL_CHUNK + 1 + (5 + 7 + 10) + 17 + 9 + 3
_HEADER = Struct("!BBH16sI")
HEADER_SIZE = _HEADER.size


class MessageType(IntEnum):
    PING = 0x01
    PONG = 0x02
    FIND_NODE_REQUEST = 0x03
    FIND_NODE_RESPONSE = 0x04
    STORE_REQUEST = 0x05
    STORE_RESPONSE = 0x06
    FIND_VALUE_REQUEST = 0x07
    FIND_VALUE_RESPONSE = 0x08
    TUNNEL_BUILD = 0x10
    TUNNEL_BUILD_OK = 0x11
    TUNNEL_BUILD_FAIL = 0x12
    TUNNEL_DATA = 0x13
    TUNNEL_ACK = 0x14
    TUNNEL_CLOSE = 0x15
    TUNNEL_PROBE = 0x16
    TUNNEL_PROBE_OK = 0x17
    SESSION_OPEN = 0x20
    SESSION_OK = 0x21
    APP_MESSAGE = 0x22
    APP_ACK = 0x23
    FILE_BEGIN = 0x30
    FILE_BLOCK = 0x31
    FILE_END = 0x32
    FILE_ACK = 0x33
    ERROR = 0x7F


class ProtocolError(ValueError):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code


@dataclass(frozen=True, slots=True)
class Header:
    version: int
    type: MessageType
    flags: int
    request_id: bytes
    payload_length: int


@dataclass(frozen=True, slots=True)
class Frame:
    header: Header
    payload: bytes


def encode_frame(
    kind: MessageType,
    request_id: bytes,
    payload: bytes,
    *,
    version: int = PROTOCOL_VERSION,
    max_payload: int = MAX_FRAME_PAYLOAD,
) -> bytes:
    if len(request_id) != 16 or version != PROTOCOL_VERSION:
        raise ProtocolError("BAD_FRAME", "invalid request id or version")
    if len(payload) > min(max_payload, MAX_FRAME_PAYLOAD):
        raise ProtocolError("LIMIT", "payload length exceeds limit")
    return (
        _HEADER.pack(version, MessageType(kind), 0, request_id, len(payload)) + payload
    )


class FrameDecoder:
    def __init__(
        self,
        *,
        version: int = PROTOCOL_VERSION,
        max_payload: int = MAX_FRAME_PAYLOAD,
        allowed_types: frozenset[MessageType] = frozenset(MessageType),
    ) -> None:
        self.version = version
        self.max_payload = min(max_payload, MAX_FRAME_PAYLOAD)
        self.allowed_types = allowed_types
        self._header: Header | None = None
        self._buffer = bytearray()

    @property
    def bytes_needed(self) -> int:
        size = HEADER_SIZE if self._header is None else self._header.payload_length
        return size - len(self._buffer)

    def feed(self, data: bytes) -> Iterator[Frame]:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            count = min(self.bytes_needed, len(view) - offset)
            self._buffer.extend(view[offset : offset + count])
            offset += count
            if self.bytes_needed:
                continue
            if self._header is None:
                self._header = self._decode_header()
                self._buffer.clear()
                if self._header.payload_length:
                    continue
            result = Frame(self._header, bytes(self._buffer))
            self._header = None
            self._buffer.clear()
            yield result

    def finish(self) -> None:
        if self._header is not None or self._buffer:
            raise ProtocolError("BAD_FRAME", "truncated frame")

    def _decode_header(self) -> Header:
        version, wire_type, flags, request_id, length = _HEADER.unpack(self._buffer)
        if length > self.max_payload:
            raise ProtocolError("LIMIT", "payload length exceeds limit")
        if version != self.version or flags:
            raise ProtocolError("BAD_FRAME", "unsupported version or flags")
        try:
            kind = MessageType(wire_type)
        except ValueError:
            raise ProtocolError("BAD_FRAME", "unknown message type") from None
        if kind not in self.allowed_types:
            raise ProtocolError("BAD_FRAME", "invalid message direction")
        if kind == MessageType.TUNNEL_DATA and length > MAX_TUNNEL_DATA_PAYLOAD:
            raise ProtocolError("LIMIT", "tunnel payload length exceeds limit")
        return Header(version, kind, flags, request_id, length)
