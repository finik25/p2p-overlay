import asyncio
import json
from time import time_ns
from types import SimpleNamespace

import pytest

from overlay.config import TransportConfig, TunnelConfig
from overlay.metrics import Events
from overlay.protocol.codec import encode_payload
from overlay.protocol.frame import MessageType, ProtocolError
from overlay.protocol.schemas import TUNNEL_TYPES
from overlay.transport.stream import FramedConnection
from overlay.tunnel.circuit import TunnelManager
from overlay.tunnel.route import Route
from overlay.tunnel.stream import FragmentQueue, HopLink, TunnelStream


def build_body(contacts, index):
    return {
        "tunnel_id": bytes(16),
        "route": [peer.wire() for peer in contacts],
        "index": index,
        "max_hops": 6,
        "expires_at": time_ns() // 1_000_000 + 30_000,
    }


async def never_expected(*args):
    pytest.fail("unexpected tunnel connection or recovery")


def make_links(memory_pair, events, peer_id):
    left, right = memory_pair()
    config = TransportConfig()
    return (
        FramedConnection(left, config, events, "out", TUNNEL_TYPES, peer_id=bytes(32)),
        FramedConnection(right, config, events, "in", TUNNEL_TYPES, peer_id=peer_id),
    )


async def accept_first(manager, connection):
    try:
        frame = await connection.read_frame()
        await manager.accept(connection, frame)
    finally:
        await connection.close("test_complete")


def test_shutdown_while_successor_dial_is_pending(
    tmp_path, tunnel_contacts, memory_pair
):
    async def verify():
        contacts = tunnel_contacts[:5]
        dialing, release = asyncio.Event(), asyncio.Event()
        events = Events(tmp_path / "events.jsonl", contacts[0].node_id, "INFO")
        connection, remote = make_links(memory_pair, events, contacts[0].node_id)
        connection.peer_id = contacts[1].node_id

        async def route(*args):
            return Route(contacts, 4)

        async def connect(peer):
            dialing.set()
            await release.wait()
            return connection

        manager = TunnelManager(
            TunnelConfig(),
            SimpleNamespace(local=contacts[0], select=route),
            connect,
            never_expected,
            events,
            hop_timeout_s=1,
        )
        try:
            async with asyncio.timeout(2):
                building = asyncio.create_task(manager.build(contacts[-1].node_id))
                await dialing.wait()
                (old,) = manager.circuits.values()
                shutdown = asyncio.create_task(manager.close())
                await old.dead.wait()
                release.set()
                await shutdown
                with pytest.raises(OSError):
                    await building
                assert connection.closed and not manager.links and not manager.circuits
                assert not old.tasks and old.following is None
                assert [row["state"] for row in manager.history] == [
                    "BUILDING",
                    "CLOSING",
                    "DEAD",
                ]
        finally:
            release.set()
            await remote.close("finished")
            events.close()

    asyncio.run(verify())


def test_cancelled_stop_and_wait_write_discards_unconfirmed_offset():
    async def verify():
        inbox = FragmentQueue()
        transmitting = asyncio.Event()
        offsets = []

        async def transmit(offset, data):
            offsets.append(offset)
            transmitting.set()
            await asyncio.Future()

        stream = TunnelStream(inbox, transmit, inbox.close)
        stream.write(b"unit fragment")
        task = asyncio.create_task(stream.drain())
        await asyncio.wait_for(transmitting.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(ConnectionError):
            await stream.drain()
        assert inbox.closed and offsets == [0]

    asyncio.run(verify())


def test_peer_can_send_next_fragment_while_previous_ack_is_draining(
    tmp_path, memory_pair
):
    async def verify():
        events = Events(tmp_path / "events.jsonl", bytes(32), "INFO")
        local, peer = make_links(memory_pair, events, bytes(32))
        flushing, release, received_second = (
            asyncio.Event(),
            asyncio.Event(),
            asyncio.Event(),
        )
        offsets = []

        async def handle(link, kind, body):
            offsets.append(body["offset"])
            return MessageType.TUNNEL_ACK, {
                "tunnel_id": body["tunnel_id"],
                "next_offset": body["offset"] + 1,
            }

        async def drain():
            flushing.set()
            await release.wait()

        def received(frame, result):
            if frame.header.request_id == bytes([1]) * 16:
                received_second.set()

        local.received = received
        local.stream.drain = drain
        link = HopLink(local, 1, 2, handle, lambda _: None)
        link.start()
        try:
            async with asyncio.timeout(2):
                for offset in range(2):
                    body = encode_payload(
                        {"data": b"x", "offset": offset, "tunnel_id": bytes(16)}
                    )
                    await peer.send_frame(
                        MessageType.TUNNEL_DATA, bytes([offset]) * 16, body
                    )
                    if offset == 0:
                        await flushing.wait()
                        assert (await peer.read_frame()).header.request_id == bytes(16)
                await received_second.wait()
                assert offsets == [0]
                release.set()
                assert (await peer.read_frame()).header.request_id == bytes([1]) * 16
                assert offsets == [0, 1]
        finally:
            release.set()
            await link.close()
            await peer.close("finished")
            events.close()

    asyncio.run(verify())


@pytest.mark.parametrize("invalid", ["predecessor", "loop", "expired"])
def test_failed_build_does_not_reserve_or_forward(
    tmp_path, tunnel_contacts, memory_pair, invalid
):
    async def verify():
        contacts = tunnel_contacts[:5]
        local, expected = contacts[-1], contacts[-2]
        peer = contacts[0] if invalid == "predecessor" else expected
        events = Events(tmp_path / "events.jsonl", local.node_id, "INFO")
        manager = TunnelManager(
            TunnelConfig(),
            SimpleNamespace(local=local),
            never_expected,
            never_expected,
            events,
            hop_timeout_s=1,
        )
        outgoing, incoming = make_links(memory_pair, events, peer.node_id)
        receiver = asyncio.create_task(accept_first(manager, incoming))
        link = HopLink(outgoing, 2, 3, never_expected, lambda _: None)
        link.start()
        try:
            route = (
                contacts
                if invalid != "loop"
                else (contacts[0], contacts[0], *contacts[2:])
            )
            body = build_body(route, 4)
            if invalid == "expired":
                body["expires_at"] = 1
            reply, result = await link.request(MessageType.TUNNEL_BUILD, body)
            assert (
                reply == MessageType.TUNNEL_BUILD_FAIL
                and result["failed_id"] == local.node_id
            )
            assert manager.snapshot()["circuits"] == []
        finally:
            await link.close()
            await receiver
            await manager.close()
            events.close()

    asyncio.run(verify())


def test_unfinished_build_releases_partial_path(tmp_path, tunnel_contacts, memory_pair):
    async def verify():
        contacts = tunnel_contacts[:5]
        local = contacts[1]
        events = Events(tmp_path / "events.jsonl", local.node_id, "INFO")
        pending, silent = make_links(memory_pair, events, local.node_id)
        pending.peer_id = contacts[2].node_id

        async def connect(peer):
            assert peer == contacts[2]
            return pending

        manager = TunnelManager(
            TunnelConfig(build_timeout_s=1),
            SimpleNamespace(local=local),
            connect,
            never_expected,
            events,
            hop_timeout_s=1,
        )
        outgoing, incoming = make_links(memory_pair, events, contacts[0].node_id)
        receiver = asyncio.create_task(accept_first(manager, incoming))
        link = HopLink(outgoing, 3, 4, never_expected, lambda _: None)
        link.start()
        try:
            reply, _ = await link.request(
                MessageType.TUNNEL_BUILD, build_body(contacts, 1)
            )
            assert reply == MessageType.TUNNEL_BUILD_FAIL
            await asyncio.wait_for(receiver, 3)
            async with asyncio.timeout(3):
                while manager.circuits:
                    await asyncio.sleep(0.01)
            assert [row["state"] for row in manager.history] == [
                "BUILDING",
                "CLOSING",
                "DEAD",
            ]
            assert pending.closed
        finally:
            await link.close()
            await silent.close("test_complete")
            await manager.close()
            events.close()

    asyncio.run(verify())


@pytest.mark.parametrize("late", [False, True])
def test_bad_or_expired_ack_closes_link(tmp_path, memory_pair, late):
    async def verify():
        events = Events(tmp_path / "events.jsonl", bytes(32), "INFO")
        outgoing, incoming = make_links(memory_pair, events, bytes(32))
        lost = asyncio.Event()
        link = HopLink(
            outgoing, 0.1 if late else 2, 3, never_expected, lambda _: lost.set()
        )
        link.start()
        body = {"tunnel_id": bytes(16), "offset": 0, "data": b"payload"}
        requested = asyncio.create_task(link.request(MessageType.TUNNEL_DATA, body))
        try:
            request = await incoming.read_frame()
            if late:
                with pytest.raises(TimeoutError):
                    await requested
            payload = encode_payload(
                {"tunnel_id": bytes(16), "next_offset": 7 if late else 8}
            )
            await incoming.send_frame(
                MessageType.TUNNEL_ACK, request.header.request_id, payload
            )
            await asyncio.wait_for(lost.wait(), 2)
            if not late:
                with pytest.raises(ConnectionError):
                    await requested
            assert link.closed
        finally:
            await link.close()
            await incoming.close("test_complete")
            events.close()

    asyncio.run(verify())


def test_late_old_data_cannot_open_another_circuit(
    tmp_path, tunnel_contacts, memory_pair
):
    async def verify():
        contacts = tunnel_contacts[:5]
        local, peer = contacts[-1], contacts[-2]
        events = Events(tmp_path / "events.jsonl", local.node_id, "INFO")
        manager = TunnelManager(
            TunnelConfig(),
            SimpleNamespace(local=local),
            never_expected,
            never_expected,
            events,
            hop_timeout_s=1,
        )
        outgoing, incoming = make_links(memory_pair, events, peer.node_id)
        receiver = asyncio.create_task(accept_first(manager, incoming))
        link = HopLink(outgoing, 2, 3, never_expected, lambda _: None)
        link.start()
        try:
            reply, _ = await link.request(
                MessageType.TUNNEL_BUILD, build_body(contacts, 4)
            )
            assert reply == MessageType.TUNNEL_BUILD_OK
            old = manager.circuits[bytes(16)]
            manager._finish(old, "NORMAL")
            payload = {"tunnel_id": old.tunnel_id, "offset": 0, "data": b"late"}
            with pytest.raises(ProtocolError, match="tunnel is not active"):
                await manager._handle(old.previous, MessageType.TUNNEL_DATA, payload)
            await manager.close_tunnel(bytes(16))
            assert manager.snapshot()["circuits"] == []
            stale, incoming = make_links(memory_pair, events, peer.node_id)
            try:
                await stale.send_frame(
                    MessageType.TUNNEL_DATA, bytes(16), encode_payload(payload)
                )
                with pytest.raises(
                    ProtocolError, match="first tunnel frame must be BUILD"
                ):
                    await accept_first(manager, incoming)
            finally:
                await stale.close("test_complete")
            assert manager.snapshot()["circuits"] == []
        finally:
            await link.close()
            await receiver
            await manager.close()
            events.close()
        rows = [
            json.loads(row)
            for row in (tmp_path / "events.jsonl").read_text().splitlines()
        ]
        assert not any(row["event"] == "tunnel_data" for row in rows)

    asyncio.run(verify())
