"""Deterministic CBOR with a bounded structural check before decoding."""

import cbor2

from .frame import (
    FILE_CHUNK_BYTES,
    MAX_FRAME_PAYLOAD,
    MAX_RECORD_BYTES,
    MAX_TUNNEL_CHUNK,
    MessageType,
    ProtocolError,
)


_MAX_DEPTH = 8
_MAX_MAP = 24
_MAX_ARRAY = 16
_MAX_BINARY = FILE_CHUNK_BYTES
_MAX_TEXT = 32_768
_UINT_WIDTHS = {24: 1, 25: 2, 26: 4, 27: 8}
_UINT_MINIMUMS = {1: 24, 2: 256, 4: 65_536, 8: 4_294_967_296}


def _invalid() -> ProtocolError:
    return ProtocolError("BAD_SCHEMA", "invalid deterministic CBOR")


class _Structure:
    def __init__(self, payload: bytes, kind: MessageType | None) -> None:
        self.data = memoryview(payload)
        self.kind = kind
        self.offset = 0

    def take(self, count: int) -> memoryview:
        end = self.offset + count
        if end > len(self.data):
            raise _invalid()
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def head(self) -> tuple[int, int]:
        byte = self.take(1)[0]
        major, value = byte >> 5, byte & 31
        if value < 24:
            return major, value
        width = _UINT_WIDTHS.get(value)
        if width is None:
            raise _invalid()
        value = int.from_bytes(self.take(width), "big")
        if value < _UINT_MINIMUMS[width]:
            raise _invalid()
        return major, value

    def item(
        self,
        depth: int,
        *,
        root: bool = False,
        long_text: bool = False,
        fragment: bool = False,
    ) -> None:
        if depth > _MAX_DEPTH:
            raise _invalid()
        major, value = self.head()
        if fragment and (major != 2 or not 1 <= value <= MAX_TUNNEL_CHUNK):
            raise _invalid()
        if root and major != 5:
            raise _invalid()
        if major == 0:
            return
        if major == 2 and value <= _MAX_BINARY:
            self.take(value)
            return
        if major == 3 and value <= (_MAX_TEXT if long_text else 256):
            self.take(value)
            return
        if major == 4 and value <= _MAX_ARRAY:
            for _ in range(value):
                self.item(depth + 1)
            return
        if major == 5 and value <= _MAX_MAP:
            self.mapping(value, depth)
            return
        raise _invalid()

    def mapping(self, count: int, depth: int) -> None:
        previous = (0, b"")
        for _ in range(count):
            start = self.offset
            major, length = self.head()
            if major != 3 or not 1 <= length <= 256:
                raise _invalid()
            key = bytes(self.take(length))
            encoded = bytes(self.data[start : self.offset])
            order = (len(encoded), encoded)
            if not key.isascii() or order <= previous:
                raise _invalid()
            previous = order
            start_value = self.offset
            self.item(
                depth + 1,
                long_text=key == b"text",
                fragment=depth == 1
                and self.kind == MessageType.TUNNEL_DATA
                and key == b"data",
            )
            if (
                depth == 1
                and key == b"record"
                and self.kind
                in (MessageType.STORE_REQUEST, MessageType.FIND_VALUE_RESPONSE)
                and self.offset - start_value > MAX_RECORD_BYTES
            ):
                raise ProtocolError("LIMIT", "record exceeds size limit")


def _check(payload: bytes, kind: MessageType | None = None) -> None:
    if len(payload) > MAX_FRAME_PAYLOAD:
        raise _invalid()
    structure = _Structure(payload, kind)
    structure.item(1, root=True)
    if structure.offset != len(payload):
        raise _invalid()


def encode_payload(body: dict) -> bytes:
    payload = cbor2.dumps(body, canonical=True)
    _check(payload)
    return payload


def decode_payload(payload: bytes, *, kind: MessageType | None = None) -> dict:
    _check(payload, kind)
    try:
        return cbor2.loads(payload)
    except (ValueError, cbor2.CBORDecodeError):
        raise _invalid() from None
