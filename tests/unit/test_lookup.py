import asyncio
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from overlay.dht.lookup import lookup_node
from overlay.dht.routing import Contact, RoutingTable, bucket_index, xor_distance
from overlay.metrics import Events
from overlay.protocol.rpc import RpcError
from overlay.security.identity import (
    load_public_identity,
    locked_state,
    matches_node_id,
    node_id_from_public_key,
)


ZERO = bytes(32)
RFC_PUBLIC_KEY = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)


def make_contact(port):
    public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return Contact(node_id_from_public_key(public_key), public_key, "127.0.0.1", port)


def test_t2_1_to_t2_3_persistent_identity_and_vector(tmp_path):
    with locked_state(tmp_path / "a"):
        first = load_public_identity(tmp_path / "a")
    with locked_state(tmp_path / "a"):
        assert load_public_identity(tmp_path / "a") == first
    with locked_state(tmp_path / "b"):
        second = load_public_identity(tmp_path / "b")
    assert first[0] != second[0]
    assert first[0] == sha256(first[1]).digest()
    expected = bytes.fromhex(
        "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9"
    )
    assert node_id_from_public_key(RFC_PUBLIC_KEY) == expected
    assert matches_node_id(expected, RFC_PUBLIC_KEY)


@pytest.mark.parametrize(
    ("wire", "distance", "index"),
    [
        ("00" * 31 + "01", 1, 0),
        ("00" * 30 + "0100", 256, 8),
        ("80" + "00" * 31, 2**255, 255),
        ("ff" * 32, 2**256 - 1, 255),
    ],
)
def test_t2_5_unsigned_xor_vectors(wire, distance, index):
    peer = bytes.fromhex(wire)
    assert xor_distance(ZERO, peer) == xor_distance(peer, ZERO) == distance
    assert bucket_index(ZERO, peer) == index


def test_t2_6_to_t2_9_lru_serializes_parallel_replacements(tmp_path):
    async def verify():
        peers = []
        while len(peers) < 5:
            peer = make_contact(9201 + len(peers))
            if bucket_index(ZERO, peer.node_id) == 255:
                peers.append(peer)
        first, second, third, fourth, fifth = peers
        probing = asyncio.Event()
        release = asyncio.Event()
        checked = []

        async def probe(peer):
            checked.append(peer)
            if peer == second:
                probing.set()
                await release.wait()
                return True
            return False

        events = Events(tmp_path / "events.jsonl", ZERO, "INFO")
        try:
            table = RoutingTable(ZERO, probe, events)

            async def add(peer):
                return await table.observe(peer, confirmed=True)

            def members():
                return [
                    value["node_id"]
                    for value in table.snapshot()["buckets"][255]["contacts"]
                ]

            for peer in (first, second, third, first):
                assert await add(peer)
            assert members() == [peer.node_id.hex() for peer in (second, third, first)]
            insertion = asyncio.create_task(add(fourth))
            await asyncio.wait_for(probing.wait(), 1)
            competing = asyncio.create_task(add(fifth))
            await asyncio.sleep(0)
            assert not insertion.done() and not competing.done()
            assert members() == [peer.node_id.hex() for peer in (second, third, first)]
            release.set()
            assert await asyncio.gather(insertion, competing) == [False, True]
            assert checked == [second, third]
            assert members() == [peer.node_id.hex() for peer in (first, second, fifth)]
            assert table.snapshot()["contact_count"] == 3
        finally:
            events.close()

    asyncio.run(verify())


def test_parallel_alpha_follow_referral_and_deduplicate(tmp_path):
    async def verify():
        neighbors = [make_contact(port) for port in range(9201, 9204)]
        goal = make_contact(9300)
        events = Events(tmp_path / "events.jsonl", ZERO, "INFO")
        all_started = asyncio.Event()
        queries = []

        async def probe(peer):
            return True

        async def query(peer, target):
            assert target == goal.node_id
            queries.append(peer)
            if peer == goal:
                return []
            if len(queries) == 3:
                all_started.set()
            await asyncio.wait_for(all_started.wait(), 1)
            return [goal, goal]

        try:
            table = RoutingTable(ZERO, probe, events)
            for peer in neighbors:
                assert await table.observe(peer, confirmed=True)
            result = await lookup_node(goal.node_id, table, query, events, timeout_s=2)
            assert result.found and not result.target_known_before
            assert set(queries[:3]) == set(neighbors) and queries[3:] == [goal]
            assert result.rpc_count == 4 and len(result.iterations) == 2
            assert result.iterations[1]["attempts"][0]["discovered_via"] in {
                peer.node_id.hex() for peer in neighbors
            }
            assert not table.contains(goal.node_id)
        finally:
            events.close()

    asyncio.run(verify())


def test_cancelled_lru_probe_leaves_bucket_intact_and_unlocked(tmp_path):
    async def verify():
        peers = []
        while len(peers) < 4:
            peer = make_contact(9300 + len(peers))
            if bucket_index(ZERO, peer.node_id) == 255:
                peers.append(peer)
        started = asyncio.Event()

        async def probe(peer):
            assert peer == peers[0]
            started.set()
            await asyncio.Future()

        events = Events(tmp_path / "events.jsonl", ZERO, "INFO")
        try:
            table = RoutingTable(ZERO, probe, events)
            for peer in peers[:3]:
                await table.observe(peer, confirmed=True)
            before = table.snapshot()
            insertion = asyncio.create_task(table.observe(peers[3], confirmed=True))
            await asyncio.wait_for(started.wait(), 1)
            insertion.cancel()
            with pytest.raises(asyncio.CancelledError):
                await insertion
            assert table.snapshot() == before
            assert await asyncio.wait_for(table.observe(peers[0], confirmed=True), 1)
        finally:
            events.close()

    asyncio.run(verify())


def test_lookup_replaces_failed_candidate_and_stops_at_stable_top_k(tmp_path):
    async def verify():
        peers = sorted(
            (make_contact(port) for port in range(9201, 9207)),
            key=lambda peer: peer.node_id,
        )
        failed, first, second, replacement, extra, unused = peers
        queried = []
        events = Events(tmp_path / "events.jsonl", unused.node_id, "INFO")

        async def probe(peer):
            return True

        async def query(peer, target):
            queried.append(peer)
            if peer == failed:
                raise RpcError("read_timeout")
            return [extra, replacement] if peer == first else []

        try:
            table = RoutingTable(unused.node_id, probe, events)
            for peer in (failed, first, second):
                await table.observe(peer, confirmed=True)
            result = await lookup_node(ZERO, table, query, events, timeout_s=2)
            assert result.status == "exhausted" and not result.found
            assert set(queried) == {failed, first, second, replacement}
            assert result.closest == (first, second, replacement)
            assert result.as_json()["timeouts"] == [failed.node_id.hex()]
            assert table.contains(failed.node_id)
        finally:
            events.close()

    asyncio.run(verify())


def test_overall_deadline_keeps_completed_partial_results(tmp_path):
    async def verify():
        quick, slow = make_contact(9201), make_contact(9202)
        events = Events(tmp_path / "events.jsonl", ZERO, "INFO")
        cancelled = asyncio.Event()

        async def probe(peer):
            return True

        async def query(peer, target):
            if peer == quick:
                return []
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        try:
            table = RoutingTable(ZERO, probe, events)
            for peer in (quick, slow):
                await table.observe(peer, confirmed=True)
            result = await lookup_node(ZERO, table, query, events, timeout_s=0.1)
            assert result.status == "deadline" and result.closest == (quick,)
            assert result.rpc_count == 2
            assert result.as_json()["timeouts"] == [slow.node_id.hex()]
            assert cancelled.is_set()
        finally:
            events.close()

    asyncio.run(verify())


def test_unavailable_first_k_leave_room_for_verified_local_alternatives(tmp_path):
    async def verify():
        peers = sorted(
            (make_contact(9201 + i) for i in range(4)),
            key=lambda contact: contact.node_id,
        )
        # Pick an ID near the first contact so the four span multiple buckets.
        local_id = (int.from_bytes(peers[0].node_id, "big") ^ 1).to_bytes(32, "big")
        events = Events(tmp_path / "events.jsonl", local_id, "INFO")

        async def already_verified(peer):
            pytest.fail("unexpected eviction")

        async def query(peer, target):
            if peer != peers[-1]:
                raise RpcError("connect_error")
            return []

        try:
            table = RoutingTable(local_id, already_verified, events)
            for peer in peers:
                assert await table.observe(peer, confirmed=True)
            result = await lookup_node(ZERO, table, query, events, timeout_s=2)
            assert result.closest == (peers[-1],) and result.rpc_count == 4
            assert len(result.iterations[0]["attempts"]) == 3
        finally:
            events.close()

    asyncio.run(verify())
