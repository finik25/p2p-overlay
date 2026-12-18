from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from overlay.dht.records import (
    create_record,
    record_key,
    signing_bytes,
    validate_record,
)
from overlay.dht.store import RecordStore
from overlay.protocol.frame import ProtocolError


NOW = 1_700_000_000_000
ADDRESS = {"host": "127.0.0.1", "port": 9201}


@pytest.mark.parametrize(
    ("mutation", "code", "reason"),
    [
        ("owner", "BAD_PEER", "owner or key"),
        ("key", "BAD_PEER", "owner or key"),
        ("size", "LIMIT", "size limit"),
        ("host", "BAD_SCHEMA", "invalid address"),
        ("port", "BAD_SCHEMA", "invalid address"),
        ("duplicate", "BAD_SCHEMA", "sorted and unique"),
        ("unordered", "BAD_SCHEMA", "sorted and unique"),
        ("many_addresses", "BAD_SCHEMA", "address count"),
        ("issued_future", "STALE", "validity interval"),
        ("expired", "STALE", "validity interval"),
        ("ttl", "BAD_SCHEMA", "record TTL"),
        ("signature", "BAD_PEER", "invalid record signature"),
        ("sequence", "BAD_SCHEMA", "record integer"),
    ],
)
def test_reject_invalid_records(mutation, code, reason):
    private = Ed25519PrivateKey.generate()
    record = create_record(private, [ADDRESS, {**ADDRESS, "port": 9202}], 1, NOW, 120)
    record = deepcopy(record)
    key = record_key(record["node_id"])
    now = NOW
    if mutation == "owner":
        record["identity_public_key"] = bytes(32)
    elif mutation == "key":
        key = bytes(32)
    elif mutation == "size":
        record["signature"] = bytes(2048)
    elif mutation == "host":
        record["addresses"][0]["host"] = "192.0.2.1"
    elif mutation == "port":
        record["addresses"][0]["port"] = 0
    elif mutation == "duplicate":
        record["addresses"][1] = record["addresses"][0]
    elif mutation == "unordered":
        record["addresses"].reverse()
    elif mutation == "many_addresses":
        record["addresses"] *= 3
    elif mutation == "issued_future":
        now -= 1
    elif mutation == "expired":
        now = record["expires_at"]
    elif mutation == "ttl":
        record["expires_at"] += 181_000
    elif mutation == "signature":
        record["signature"] = bytes(64)
    elif mutation == "sequence":
        record["sequence_number"] = 0
    if mutation not in ("size", "signature"):
        record["signature"] = private.sign(signing_bytes(record))
    with pytest.raises(ProtocolError, match=reason) as failure:
        validate_record(key, record, now)
    assert failure.value.code == code


def test_same_version_conflict_and_rollback_survive_cleanup_and_restart(tmp_path):
    now = NOW
    identity = Ed25519PrivateKey.generate()
    latest = create_record(identity, [ADDRESS], 5, now, 120)
    conflict = create_record(identity, [{**ADDRESS, "port": 9999}], 5, now, 300)
    stale = create_record(identity, [ADDRESS], 4, now, 300)
    key = record_key(latest["node_id"])
    path = tmp_path / "dht.sqlite"
    store = RecordStore(path, lambda: now)
    try:
        store.accept(key, latest)
        with pytest.raises(ProtocolError, match="same version"):
            store.accept(key, conflict)
        assert store.read(key) == latest
        now += 120_000
        assert store.cleanup() == 1
    finally:
        store.close()
    reopened = RecordStore(path, lambda: now)
    try:
        assert reopened.read(key) is None
        with pytest.raises(ProtocolError, match="rolled back"):
            reopened.accept(key, stale)
        with pytest.raises(ProtocolError, match="same version"):
            reopened.accept(key, conflict)
        assert reopened.reserve_sequence(key) == 6
        assert reopened.read(key) is None
    finally:
        reopened.close()
