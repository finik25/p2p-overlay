"""Payload schemas for node discovery and signed records."""

import re
from typing import Final

from ..config import K_BUCKET_SIZE
from ..dht.records import record_bytes, validate_address
from ..security.identity import matches_node_id
from .codec import encode_payload
from .frame import (
    FILE_CHUNK_BYTES,
    MAX_FILE_BYTES,
    MAX_TUNNEL_CHUNK,
    MAX_TUNNEL_HOPS,
    MessageType,
    ProtocolError,
)


PING = MessageType.PING
PONG = MessageType.PONG
FIND_NODE_REQUEST = MessageType.FIND_NODE_REQUEST
FIND_NODE_RESPONSE = MessageType.FIND_NODE_RESPONSE
STORE_REQUEST = MessageType.STORE_REQUEST
STORE_RESPONSE = MessageType.STORE_RESPONSE
FIND_VALUE_REQUEST = MessageType.FIND_VALUE_REQUEST
FIND_VALUE_RESPONSE = MessageType.FIND_VALUE_RESPONSE
ERROR = MessageType.ERROR
BUILD, BUILD_OK, BUILD_FAIL, DATA, ACK, CLOSE, PROBE, PROBE_OK = (
    MessageType(value) for value in range(0x10, 0x18)
)
TUNNEL_TYPES = frozenset(
    {BUILD, BUILD_OK, BUILD_FAIL, DATA, ACK, CLOSE, PROBE, PROBE_OK}
)
TUNNEL_REASONS = frozenset(
    {
        "NORMAL",
        "HOP_FAILED",
        "EXPIRED",
        "NO_ROUTE",
        "BAD_ROUTE",
        "BAD_PEER",
        "TIMEOUT",
        "SHUTDOWN",
    }
)
SESSION_OPEN, SESSION_OK, APP_MESSAGE, APP_ACK = (
    MessageType(value) for value in range(0x20, 0x24)
)
FILE_BEGIN, FILE_BLOCK, FILE_END, FILE_ACK = (
    MessageType(value) for value in range(0x30, 0x34)
)
FILE_PHASES = {FILE_BEGIN: "begin", FILE_BLOCK: "block", FILE_END: "end"}
APP_TYPES = frozenset(
    {SESSION_OPEN, SESSION_OK, APP_MESSAGE, APP_ACK, ERROR, FILE_ACK, *FILE_PHASES}
)
_FILE_NAME = re.compile(r"[A-Za-z0-9._-]{1,96}")
_WINDOWS_DEVICES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)),
}


def validate_text(text: object) -> bytes:
    if type(text) is str and len(text) <= 32768:
        try:
            data = text.encode("utf-8")
            if len(data) <= 32768:
                return data
        except UnicodeError:
            pass
    raise ProtocolError("BAD_SCHEMA", "invalid message text")


RESPONSE_TYPES: Final = {
    PING: PONG,
    FIND_NODE_REQUEST: FIND_NODE_RESPONSE,
    STORE_REQUEST: STORE_RESPONSE,
    FIND_VALUE_REQUEST: FIND_VALUE_RESPONSE,
}
ERROR_CODES: Final = frozenset(
    {
        "BAD_FRAME",
        "BAD_SCHEMA",
        "BAD_PEER",
        "STALE",
        "CONFLICT",
        "LIMIT",
        "TIMEOUT",
        "NO_ROUTE",
        "BAD_HASH",
        "UNKNOWN_FILE",
    }
)


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ProtocolError("BAD_SCHEMA", reason)


def _fields(value: object, *names: str) -> None:
    require(type(value) is dict and value.keys() == set(names), "invalid fields")


def _uint(value: object, maximum: int = 2**64 - 1) -> None:
    require(type(value) is int and 0 <= value <= maximum, "invalid unsigned integer")


def _bytes(value: object, length: int) -> None:
    require(type(value) is bytes and len(value) == length, "invalid binary field")


def file_chunk_count(size: int) -> int:
    return (size + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES


def validate_file_name(name: object) -> None:
    require(
        type(name) is str
        and _FILE_NAME.fullmatch(name) is not None
        and not name.startswith(".")
        and not name.endswith(".")
        and name.split(".", 1)[0].upper() not in _WINDOWS_DEVICES,
        "invalid file name",
    )


def _validate_file(kind: MessageType, body: dict) -> None:
    common = ("session_id", "file_id")
    if kind == FILE_BEGIN:
        _fields(body, *common, "name", "size", "chunk_bytes", "chunk_count", "sha256")
        validate_file_name(body["name"])
        _uint(body["size"])
        if body["size"] > MAX_FILE_BYTES:
            raise ProtocolError("LIMIT", "file size exceeds protocol limit")
        _uint(body["chunk_bytes"], FILE_CHUNK_BYTES)
        _uint(body["chunk_count"], file_chunk_count(MAX_FILE_BYTES))
        require(
            body["chunk_bytes"] == FILE_CHUNK_BYTES
            and body["chunk_count"] == file_chunk_count(body["size"]),
            "inconsistent file chunk geometry",
        )
        _bytes(body["sha256"], 32)
    elif kind == FILE_BLOCK:
        _fields(body, *common, "index", "block_sha256", "data")
        _uint(body["index"], file_chunk_count(MAX_FILE_BYTES) - 1)
        _bytes(body["block_sha256"], 32)
        require(
            type(body["data"]) is bytes and 1 <= len(body["data"]) <= FILE_CHUNK_BYTES,
            "invalid file block",
        )
    elif kind == FILE_END:
        _fields(body, *common)
    else:
        fields = (*common, "phase", "status")
        if type(body) is dict and body.get("phase") == "block":
            _fields(body, *fields, "index")
            _uint(body["index"], file_chunk_count(MAX_FILE_BYTES) - 1)
        else:
            _fields(body, *fields)
            require(body["phase"] in ("begin", "end"), "invalid file ACK phase")
        require(body["status"] in ("ok", "duplicate"), "invalid file ACK status")
    _bytes(body["session_id"], 16)
    _bytes(body["file_id"], 16)


def validate_contact(contact: object) -> None:
    _fields(
        contact, "node_id", "identity_algorithm", "identity_public_key", "host", "port"
    )
    _bytes(contact["node_id"], 32)
    _bytes(contact["identity_public_key"], 32)
    require(contact["identity_algorithm"] == "Ed25519", "invalid identity algorithm")
    validate_address(contact["host"], contact["port"])
    require(
        matches_node_id(contact["node_id"], contact["identity_public_key"]),
        "invalid node id",
    )
    require(len(encode_payload(contact)) <= 512, "contact exceeds limit")


def _validate_contacts(
    contacts, target: bytes, bucket_size: int, responder: bytes | None = None
) -> None:
    require(type(contacts) is list and len(contacts) <= bucket_size, "invalid contacts")
    for contact in contacts:
        validate_contact(contact)
        require(contact["node_id"] != responder, "response contains responder")
    target_number = int.from_bytes(target, "big")
    distances = [int.from_bytes(c["node_id"], "big") ^ target_number for c in contacts]
    require(distances == sorted(set(distances)), "contacts out of order or duplicated")


def _validate_tunnel(kind: MessageType, body: dict) -> None:
    fields = {
        BUILD: ("route", "index", "expires_at", "max_hops"),
        BUILD_OK: ("confirmed",),
        BUILD_FAIL: ("reason", "failed_id"),
        DATA: ("offset", "data"),
        ACK: ("next_offset",),
        CLOSE: ("reason",),
        PROBE: (),
        PROBE_OK: (),
    }
    _fields(body, "tunnel_id", *fields[kind])
    _bytes(body["tunnel_id"], 16)
    if kind == BUILD:
        route = body["route"]
        require(
            type(route) is list and 5 <= len(route) <= MAX_TUNNEL_HOPS + 1,
            "invalid tunnel route length",
        )
        for contact in route:
            validate_contact(contact)
        _uint(body["index"], MAX_TUNNEL_HOPS)
        _uint(body["expires_at"])
        _uint(body["max_hops"], MAX_TUNNEL_HOPS)
        require(
            1 <= body["index"] < len(route) and len(route) - 1 <= body["max_hops"],
            "invalid hop index or limit",
        )
    elif kind == BUILD_OK:
        confirmed = body["confirmed"]
        require(
            type(confirmed) is list and 1 <= len(confirmed) <= MAX_TUNNEL_HOPS,
            "invalid build confirmation",
        )
        for node_id in confirmed:
            _bytes(node_id, 32)
    elif kind in (BUILD_FAIL, CLOSE):
        require(
            type(body["reason"]) is str and body["reason"] in TUNNEL_REASONS,
            "invalid tunnel reason",
        )
        if kind == BUILD_FAIL:
            _bytes(body["failed_id"], 32)
    elif kind == DATA:
        data = body["data"]
        require(
            type(data) is bytes and 1 <= len(data) <= MAX_TUNNEL_CHUNK,
            "invalid tunnel fragment",
        )
        _uint(body["offset"], 2**64 - 1 - len(data))
    elif kind == ACK:
        _uint(body["next_offset"])
        require(body["next_offset"] > 0, "invalid tunnel acknowledgement")


def validate_payload(
    kind: MessageType, body: dict, *, bucket_size: int = K_BUCKET_SIZE
) -> None:
    if kind == PING:
        _fields(body, "sender", "timestamp_ms")
        validate_contact(body["sender"])
        _uint(body["timestamp_ms"])
    elif kind == PONG:
        _fields(body, "responder", "ping_timestamp_ms", "responder_timestamp_ms")
        validate_contact(body["responder"])
        _uint(body["ping_timestamp_ms"])
        _uint(body["responder_timestamp_ms"])
    elif kind == FIND_NODE_REQUEST:
        _fields(body, "sender", "target_node_id")
        validate_contact(body["sender"])
        _bytes(body["target_node_id"], 32)
    elif kind == FIND_NODE_RESPONSE:
        _fields(body, "responder", "target_node_id", "contacts")
        validate_contact(body["responder"])
        _bytes(body["target_node_id"], 32)
        _validate_contacts(
            body["contacts"],
            body["target_node_id"],
            bucket_size,
            body["responder"]["node_id"],
        )
    elif kind == STORE_REQUEST:
        _fields(body, "key", "record")
        _bytes(body["key"], 32)
        record_bytes(body["record"])
    elif kind == STORE_RESPONSE:
        _fields(body, "key", "sequence_number", "status")
        _bytes(body["key"], 32)
        _uint(body["sequence_number"])
        require(
            body["sequence_number"] > 0 and body["status"] in ("stored", "duplicate"),
            "invalid STORE ACK",
        )
    elif kind == FIND_VALUE_REQUEST:
        _fields(body, "key")
        _bytes(body["key"], 32)
    elif kind == FIND_VALUE_RESPONSE:
        variant = "record" if "record" in body else "contacts"
        _fields(body, "key", variant)
        _bytes(body["key"], 32)
        if variant == "record":
            record_bytes(body["record"])
        else:
            _validate_contacts(body["contacts"], body["key"], bucket_size)
    elif kind in TUNNEL_TYPES:
        _validate_tunnel(kind, body)
    elif kind in (SESSION_OPEN, SESSION_OK):
        _fields(body, "session_id", "tunnel_id", "source_id", "destination_id")
        _bytes(body["session_id"], 16)
        _bytes(body["tunnel_id"], 16)
        _bytes(body["source_id"], 32)
        _bytes(body["destination_id"], 32)
    elif kind in (APP_MESSAGE, APP_ACK):
        field = "text" if kind == APP_MESSAGE else "status"
        _fields(body, "session_id", "message_id", field)
        _bytes(body["session_id"], 16)
        _bytes(body["message_id"], 16)
        if kind == APP_MESSAGE:
            validate_text(body["text"])
        else:
            require(
                body["status"] in ("delivered", "duplicate"),
                "invalid message acknowledgement",
            )
    elif kind in FILE_PHASES or kind == FILE_ACK:
        _validate_file(kind, body)
    elif kind == ERROR:
        _fields(body, "code", "message")
        require(
            type(body["code"]) is str and body["code"] in ERROR_CODES,
            "invalid error code",
        )
        message = body["message"]
        require(
            type(message) is str and len(message.encode("utf-8")) <= 128,
            "invalid error message",
        )
    else:
        raise ProtocolError("BAD_FRAME", "unsupported message type")
