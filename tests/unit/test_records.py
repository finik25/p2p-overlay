import asyncio

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from overlay.config import DhtConfig, NodeConfig, TransportConfig
from overlay.dht.records import (
    create_record,
    record_key,
    signing_bytes,
    validate_record,
)
from overlay.dht.routing import Contact, bucket_index, nearest
from overlay.dht.store import RecordStore
from overlay.node import Node
from overlay.protocol.frame import MessageType, ProtocolError
from overlay.protocol.rpc import RemoteRpcError, RpcError
from overlay.security.identity import node_id_from_public_key


NOW = 1_700_000_000_000


def test_canonical_signature_vector():
    record = {
        "node_id": bytes.fromhex(
            "c49e9e1ff8c1469dba9013a535e0c31bb55ad5837816b57bbaeebd69423bf0c1"
        ),
        "identity_public_key": bytes.fromhex(
            "2f5f2d2f77bd201433a67c554ccb09bea11ba15329d5d3a4e73396a33aaf3dd2"
        ),
        "addresses": [{"port": 9201, "host": "127.0.0.1"}],
        "sequence_number": 1,
        "issued_at": NOW,
        "expires_at": NOW + 240_000,
        "signature": bytes.fromhex(
            "b1c8597776099127ee713fdad4ad006e45ef0559202ac40e067d4eaa2e0976bf72"
            "cf51e646b72362de3cc81c48e33c3da4f6eea1a7835c341cba926e6923af09"
        ),
    }
    assert signing_bytes(record).hex() == (
        "6f7665726c61792d6e6f64652d7265636f72642d763100a6676e6f64655f69645820"
        "c49e9e1ff8c1469dba9013a535e0c31bb55ad5837816b57bbaeebd69423bf0c1"
        "6961646472657373657381a264686f7374693132372e302e302e3164706f72741923f1"
        "696973737565645f61741b0000018bcfe568006a657870697265735f61741b0000018bcfe91180"
        "6f73657175656e63655f6e756d62657201736964656e746974795f7075626c69635f6b65795820"
        "2f5f2d2f77bd201433a67c554ccb09bea11ba15329d5d3a4e73396a33aaf3dd2"
    )
    key = record_key(record["node_id"])
    assert (
        key.hex() == "9575d7321b69eee7779b1badb96e2b82564b336263a58c7a7acd7b66989b4dbe"
    )
    assert validate_record(key, record, NOW) == validate_record(
        key, dict(reversed(list(record.items()))), NOW
    )


@pytest.mark.parametrize("ttl", [120, 300])
def test_ttl_boundary_and_unsigned_versions(tmp_path, ttl):
    now = NOW
    store = RecordStore(tmp_path / "records.sqlite", lambda: now)
    try:
        private = Ed25519PrivateKey.generate()
        record = create_record(
            private, [{"host": "127.0.0.1", "port": 9201}], 2**64 - 1, now, ttl
        )
        key = record_key(record["node_id"])
        assert store.accept(key, record) == "stored"
        assert store.accept(key, record) == "duplicate"
        now = record["expires_at"] - 1
        assert store.read(key) == record
        assert store.cleanup() == 0
        now += 1
        assert store.read(key) is None
        assert store.cleanup() == 1
    finally:
        store.close()


def test_controlled_clock_refresh_and_owner_republish(tmp_path):
    async def verify():
        now = NOW
        config = NodeConfig(
            tmp_path,
            9201,
            TransportConfig(),
            dht=DhtConfig(first_seed=True, ttl_s=120, republish_s=1),
        )
        node = Node(config, now_ms=lambda: now)
        try:
            first, _ = await node.publish_record()
            # This node is alone so its valid local body is present without quorum.
            assert first["sequence_number"] == 1
            fake_peer = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            contact = Contact(
                node_id_from_public_key(fake_peer), fake_peer, "127.0.0.1", 9202
            )
            await node.routing.observe(contact, confirmed=True)
            now = (
                max(node.routing.verified_buckets().values())
                + config.dht.refresh_s * 1000
            )
            targets = []

            async def lookup(target):
                targets.append(target)

            node.maintenance.refresh_lookup = lookup
            assert await node.maintenance.refresh() == bucket_index(
                node.contact["node_id"], contact.node_id
            )
            assert bucket_index(node.contact["node_id"], targets[0]) == bucket_index(
                node.contact["node_id"], contact.node_id
            )
            assert await node.maintenance.refresh() is None
        finally:
            await node.close()

        # Resume with the same state and fake wall clock. The real scheduler
        # publishes the next version at the configured monotonic interval.
        now = NOW + 60_000
        restarted = Node(config, now_ms=lambda: now)
        try:
            await restarted.join(())
            async with asyncio.timeout(4):
                while True:
                    record = restarted.records.store.read(restarted.maintenance.key)
                    if record is not None and record["sequence_number"] == 2:
                        break
                    await asyncio.sleep(0.03)
            assert record["issued_at"] == now and record["expires_at"] - now == 120_000
        finally:
            await restarted.close()

    asyncio.run(verify())


def test_republish_configuration_rejects_late_interval():
    with pytest.raises(ValueError, match="half the TTL"):
        DhtConfig(first_seed=True, ttl_s=120, republish_s=61)


async def _record_node(path, count):
    node = Node(
        NodeConfig(path, 9201, TransportConfig(), dht=DhtConfig(first_seed=True)),
        now_ms=lambda: NOW,
    )
    contacts = []
    for port in range(9202, 9202 + count):
        public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        contact = Contact(node_id_from_public_key(public), public, "127.0.0.1", port)
        await node.routing.observe(contact, confirmed=True)
        contacts.append(contact)
    return node, contacts


def test_two_distinct_acks_count_as_quorum_and_contact_failure_is_replaced(tmp_path):
    async def verify():
        node, peers = await _record_node(tmp_path, 3)
        identity = Ed25519PrivateKey.generate()
        record = create_record(
            identity, [{"host": "127.0.0.1", "port": 9201}], 1, NOW, 240
        )
        key = record_key(record["node_id"])
        rejected = next(
            peer
            for peer in nearest([node.records.local, *peers], key, 3)
            if peer in peers
        )

        async def discover(peer, target):
            return peers

        async def store(peer, kind, body):
            assert kind is MessageType.STORE_REQUEST and body["record"] == record
            if peer == rejected:
                raise RpcError("connect_error")
            return {"status": "stored"}

        try:
            node.records.discover = discover
            node.records.rpc = store
            result = await node.put_record(key, record, 240)
            assert result.success and len(set(result.acknowledgements)) == 3
            assert rejected.node_id not in result.acknowledgements
            assert any(
                attempt.node_id == rejected.node_id and not attempt.selected
                for attempt in result.attempts
            )

            async def refuse(peer, kind, body):
                if peer == rejected:
                    raise RemoteRpcError("CONFLICT")
                return {"status": "stored"}

            node.records.rpc = refuse
            result = await node.put_record(key, record, 240)
            assert result.success and len(set(result.acknowledgements)) == 2
            assert any(
                attempt.node_id == rejected.node_id and attempt.selected
                for attempt in result.attempts
            )
        finally:
            await node.close()

    asyncio.run(verify())


def test_find_value_chooses_newest_and_persists_read_watermark(tmp_path):
    async def verify():
        node, peers = await _record_node(tmp_path, 3)
        identity = Ed25519PrivateKey.generate()
        addresses = [{"host": "127.0.0.1", "port": 9201}]
        first, second, corrupt = [
            create_record(identity, addresses, seq, NOW, 240) for seq in range(1, 4)
        ]
        corrupt["signature"] = bytes(64)
        key = record_key(first["node_id"])
        variants = dict(zip(peers, (first, second, corrupt), strict=True))

        async def remote(peer, kind, body):
            assert kind is MessageType.FIND_VALUE_REQUEST and body["key"] == key
            return {"key": key, "record": variants[peer]}

        try:
            node.records.rpc = remote
            node.records.store.accept(key, first)
            assert await node.get_record(key) == second
            assert node.records.store.read(key) is None
            with pytest.raises(ProtocolError, match="rolled back"):
                node.records.store.accept(key, first)
        finally:
            await node.close()

    asyncio.run(verify())
