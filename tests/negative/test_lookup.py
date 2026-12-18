import asyncio
from dataclasses import replace
from pathlib import Path
import socket

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from overlay.config import DhtConfig, NodeConfig, Seed, TransportConfig, load_config
from overlay.dht.routing import Contact, RoutingTable
from overlay.metrics import Events
from overlay.protocol.frame import MessageType, ProtocolError
from overlay.protocol.rpc import RpcError
from overlay.protocol.schemas import validate_payload
from overlay.security.identity import (
    load_public_identity,
    matches_node_id,
    node_id_from_public_key,
)


def public_key():
    return Ed25519PrivateKey.generate().public_key().public_bytes_raw()


def test_t2_4_substituted_key_and_invalid_node_id(tmp_path):
    async def verify():
        key = public_key()
        node_id = node_id_from_public_key(key)
        impostor = Contact(node_id, public_key(), "127.0.0.1", 9202)
        events = Events(tmp_path / "events.jsonl", bytes(32), "INFO")

        async def probe(contact):
            pytest.fail("invalid identity reached the address probe")

        try:
            table = RoutingTable(bytes(32), probe, events)
            with pytest.raises(ProtocolError, match="invalid node id"):
                await table.observe(impostor, confirmed=True)
            assert table.snapshot()["contact_count"] == 0
            assert not matches_node_id(node_id, b"wrong length")
            assert not matches_node_id(bytes(31), key)
            with pytest.raises(ValueError, match="32-byte"):
                node_id_from_public_key(bytes(33))
        finally:
            events.close()

    asyncio.run(verify())


def test_refuse_self_and_require_reverse_ping_for_new_or_changed_addresses(tmp_path):
    async def verify():
        local_key, remote_key = public_key(), public_key()
        local = Contact(
            node_id_from_public_key(local_key), local_key, "127.0.0.1", 9201
        )
        remote = Contact(
            node_id_from_public_key(remote_key), remote_key, "127.0.0.1", 9202
        )
        wrong = replace(remote, port=9203)
        new = replace(remote, port=9204)
        checks = []

        async def probe(contact):
            checks.append(contact)
            return contact == new

        events = Events(tmp_path / "events.jsonl", local.node_id, "INFO")
        try:
            table = RoutingTable(local.node_id, probe, events)
            assert not await table.observe(local, confirmed=True)
            assert not await table.observe(remote)
            assert not table.contains(remote.node_id)
            assert await table.observe(remote, confirmed=True)
            assert not await table.observe(wrong)
            assert table.closest(remote.node_id) == [remote]
            assert await table.observe(new)
            assert table.closest(remote.node_id) == [new]
            assert checks == [remote, wrong, new]
            assert table.snapshot()["contact_count"] == 1
        finally:
            events.close()

    asyncio.run(verify())


def _port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_bootstrap_refuses_wrong_pin_even_if_address_responds(tmp_path, admitted_node):
    async def verify():
        def create(name: str, port: int, seeds=()):
            path = tmp_path / name
            path.mkdir()
            return admitted_node(
                NodeConfig(
                    path,
                    port,
                    TransportConfig(),
                    bootstrap_peers=seeds,
                    dht=DhtConfig(first_seed=not seeds),
                )
            )

        seed = create("seed", _port())
        wrong_pin = node_id_from_public_key(public_key())
        peer = Seed("127.0.0.1", seed.config.port, wrong_pin)
        joiner = create("joiner", _port(), (peer,))
        try:
            await seed.start()
            await joiner.start()
            with pytest.raises(RpcError, match="bootstrap_no_reachable_seed"):
                await joiner.join((peer,))
            assert joiner.get_network_state()["contact_count"] == 0
        finally:
            await asyncio.gather(seed.close(), joiner.close())

    asyncio.run(verify())


def test_missing_bootstrap_pin_is_configuration_error(tmp_path):
    profile = Path(__file__).resolve().parents[2] / "configs/pilot-02.toml"
    with pytest.raises(ValueError, match="only the first seed"):
        load_config(profile)


def test_corrupt_persistent_identity_is_not_silently_regenerated(tmp_path):
    directory = tmp_path / "identity"
    directory.mkdir()
    key_path = directory / "key.pem"
    key_path.write_bytes(b"corrupt")
    with pytest.raises(ValueError):
        load_public_identity(tmp_path)
    assert key_path.read_bytes() == b"corrupt"


@pytest.mark.parametrize(
    ("invalid", "reason"),
    [
        ("duplicate", "duplicated"),
        ("unordered", "out of order"),
        ("responder", "contains responder"),
        ("oversize", "invalid contacts"),
    ],
)
def test_t2_11_find_node_rejects_invalid_contact_sets(invalid, reason):
    def new_contact(port):
        key = public_key()
        return Contact(node_id_from_public_key(key), key, "127.0.0.1", port)

    responder = new_contact(9101)
    ordered = sorted(
        (new_contact(port) for port in range(9102, 9106)),
        key=lambda contact: contact.node_id,
    )
    sets = {
        "duplicate": [ordered[0], ordered[0]],
        "unordered": [ordered[1], ordered[0]],
        "responder": [responder],
        "oversize": ordered,
    }
    valid = {"responder": responder.wire(), "target_node_id": bytes(32)}
    validate_payload(
        MessageType.FIND_NODE_RESPONSE,
        {**valid, "contacts": [p.wire() for p in ordered[:3]]},
    )
    with pytest.raises(ProtocolError, match=reason):
        validate_payload(
            MessageType.FIND_NODE_RESPONSE,
            {**valid, "contacts": [p.wire() for p in sets[invalid]]},
        )
