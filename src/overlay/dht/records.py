"""Canonical Ed25519-signed address records."""

from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..protocol.codec import encode_payload
from ..protocol.frame import MAX_RECORD_BYTES, ProtocolError
from ..security.identity import matches_node_id, node_id_from_public_key


DOMAIN = b"overlay-node-record-v1\x00"
MAX_SEQUENCE = 2**64 - 1
_RECORD_FIELDS = {
    "node_id",
    "identity_public_key",
    "addresses",
    "sequence_number",
    "issued_at",
    "expires_at",
    "signature",
}


def record_key(node_id: bytes) -> bytes:
    if type(node_id) is not bytes or len(node_id) != 32:
        raise ProtocolError("BAD_SCHEMA", "invalid record owner")
    return sha256(b"node:" + node_id).digest()


def validate_address(host: object, port: object) -> None:
    if host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535:
        raise ProtocolError("BAD_SCHEMA", "invalid address")


def signing_bytes(record: dict) -> bytes:
    return DOMAIN + encode_payload(
        {key: value for key, value in record.items() if key != "signature"}
    )


def record_bytes(record: dict) -> bytes:
    if type(record) is not dict:
        raise ProtocolError("BAD_SCHEMA", "invalid record fields")
    payload = encode_payload(record)
    if len(payload) > MAX_RECORD_BYTES:
        raise ProtocolError("LIMIT", "record exceeds size limit")
    if record.keys() != _RECORD_FIELDS:
        raise ProtocolError("BAD_SCHEMA", "invalid record fields")
    for field in ("node_id", "identity_public_key", "signature"):
        value = record[field]
        if type(value) is not bytes or len(value) != (
            64 if field == "signature" else 32
        ):
            raise ProtocolError("BAD_SCHEMA", "invalid record binary field")
    for field in ("sequence_number", "issued_at", "expires_at"):
        value = record[field]
        minimum = 1 if field == "sequence_number" else 0
        if type(value) is not int or not minimum <= value <= MAX_SEQUENCE:
            raise ProtocolError("BAD_SCHEMA", "invalid record integer")
    addresses = record["addresses"]
    if type(addresses) is not list or not 1 <= len(addresses) <= 4:
        raise ProtocolError("BAD_SCHEMA", "invalid address count")
    pairs = []
    for address in addresses:
        if type(address) is not dict or address.keys() != {"host", "port"}:
            raise ProtocolError("BAD_SCHEMA", "invalid address fields")
        validate_address(address["host"], address["port"])
        pairs.append((address["host"], address["port"]))
    if pairs != sorted(set(pairs)):
        raise ProtocolError("BAD_SCHEMA", "addresses must be sorted and unique")
    return payload


def validate_record(key: bytes, record: dict, now_ms: int) -> bytes:
    payload = record_bytes(record)
    public = record["identity_public_key"]
    if (
        type(key) is not bytes
        or key != record_key(record["node_id"])
        or not matches_node_id(record["node_id"], public)
    ):
        raise ProtocolError("BAD_PEER", "invalid record owner or key")
    issued, expires = record["issued_at"], record["expires_at"]
    if not 120_000 <= expires - issued <= 300_000:
        raise ProtocolError("BAD_SCHEMA", "record TTL is outside 120–300 seconds")
    if now_ms < issued or now_ms >= expires:
        raise ProtocolError("STALE", "record is outside its validity interval")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            record["signature"], signing_bytes(record)
        )
    except InvalidSignature as exc:
        raise ProtocolError("BAD_PEER", "invalid record signature") from exc
    return payload


def create_record(
    identity: Ed25519PrivateKey,
    addresses: list[dict],
    sequence_number: int,
    now_ms: int,
    ttl_s: int,
) -> dict:
    public = identity.public_key().public_bytes_raw()
    record = {
        "node_id": node_id_from_public_key(public),
        "identity_public_key": public,
        "addresses": sorted(
            addresses, key=lambda address: (address["host"], address["port"])
        ),
        "sequence_number": sequence_number,
        "issued_at": now_ms,
        "expires_at": now_ms + ttl_s * 1000,
    }
    record["signature"] = identity.sign(signing_bytes(record))
    validate_record(record_key(record["node_id"]), record, now_ms)
    return record


def record_json(record: dict) -> dict:
    return {
        key: value.hex() if isinstance(value, bytes) else value
        for key, value in record.items()
    }


def record_from_json(record: dict) -> dict:
    if type(record) is not dict:
        raise ProtocolError("BAD_SCHEMA", "invalid record fields")
    return {
        key: bytes.fromhex(value)
        if key in {"node_id", "identity_public_key", "signature"}
        else value
        for key, value in record.items()
    }
