import asyncio
from collections import Counter
import json
from types import SimpleNamespace

import pytest

from overlay.config import TunnelConfig
from overlay.metrics import Events
from overlay.protocol.frame import MAX_TUNNEL_CHUNK, MessageType, ProtocolError
from overlay.protocol.schemas import validate_payload
from overlay.tunnel.circuit import Circuit, State, validate_confirmation
from overlay.tunnel.route import Route, RouteSelector
from overlay.tunnel.stream import FragmentQueue, TunnelStream


def test_route_bounds_positions_and_fsm(tunnel_contacts):
    route = Route(tunnel_contacts[:5], 4)
    route.verify_position(tunnel_contacts[2], 2, tunnel_contacts[1].node_id)
    with pytest.raises(ProtocolError, match="hop count"):
        Route(tunnel_contacts[:4], 4)
    with pytest.raises(ProtocolError, match="hop count"):
        Route(tunnel_contacts, 9)
    with pytest.raises(ProtocolError, match="repeated"):
        Route((*tunnel_contacts[:4], tunnel_contacts[0]), 6)
    with pytest.raises(ProtocolError, match="predecessor"):
        route.verify_position(tunnel_contacts[2], 2, tunnel_contacts[0].node_id)
    with pytest.raises(ValueError, match="relay count"):
        TunnelConfig(relay_count=4, max_hops=4)
    circuit = Circuit(bytes(16), route, 0, 0)
    with pytest.raises(ValueError, match="transition"):
        circuit.transition(State.DEAD)
    for state in (State.ACTIVE, State.DEGRADED, State.CLOSING, State.DEAD):
        circuit.transition(state)
    with pytest.raises(ValueError, match="transition"):
        circuit.transition(State.ACTIVE)


def test_confirmed_suffix_must_match_in_order(tunnel_contacts):
    route = Route(tunnel_contacts[:5], 4)
    validate_confirmation(
        route, 2, (MessageType.TUNNEL_BUILD_OK, {"confirmed": list(route.ids[2:])})
    )
    with pytest.raises(ProtocolError, match="invalid confirmed"):
        validate_confirmation(
            route,
            2,
            (MessageType.TUNNEL_BUILD_OK, {"confirmed": list(reversed(route.ids[2:]))}),
        )


def test_route_supplements_local_contacts_and_excludes_failed(
    tmp_path, tunnel_contacts
):
    async def verify():
        local, target, failed, one, two, three, _ = tunnel_contacts
        events = Events(tmp_path / "events.jsonl", local.node_id, "INFO")
        calls = []
        table = SimpleNamespace(closest=lambda *args, **kwargs: [one, failed, target])

        async def lookup(target_id):
            calls.append(target_id)
            if len(calls) == 1:
                return SimpleNamespace(found=True, closest=(target, one, failed))
            return SimpleNamespace(found=False, closest=(two, three))

        try:
            selector = RouteSelector(TunnelConfig(), local, table, lookup, events)
            route = await selector.select(target.node_id, {failed.node_id})
            assert calls[0] == target.node_id and len(calls) == 2
            assert route.ids[0] == local.node_id and route.ids[-1] == target.node_id
            assert set(route.ids[1:-1]) == {one.node_id, two.node_id, three.node_id}
        finally:
            events.close()
        rows = [
            json.loads(row)
            for row in (tmp_path / "events.jsonl").read_text().splitlines()
        ]
        reasons = Counter(
            row["reason"] for row in rows if row["event"] == "route_candidate_rejected"
        )
        assert reasons["recent_failure"] and reasons["endpoint"]

    asyncio.run(verify())


@pytest.mark.parametrize("length,offset", [(0, 0), (16385, 0), (1, 2**64 - 1)])
def test_fragment_wire_bounds(length, offset):
    with pytest.raises(ProtocolError):
        validate_payload(
            MessageType.TUNNEL_DATA,
            {"tunnel_id": bytes(16), "offset": offset, "data": bytes(length)},
        )


def test_byte_stream_fragment_offsets_and_bounded_inbox():
    async def verify():
        inbox = FragmentQueue()
        writes = []

        async def transmit(offset, data):
            writes.append((offset, len(data)))

        stream = TunnelStream(inbox, transmit, inbox.close)
        for offset in range(4):
            await inbox.put(offset, b"z")
        waiting = asyncio.create_task(inbox.put(4, b"z"))
        await asyncio.sleep(0)
        assert not waiting.done()
        assert await stream.read(1) == b"z"
        await waiting
        stream.write(bytes(MAX_TUNNEL_CHUNK * 2 + 5))
        await stream.drain()
        assert writes == [
            (0, MAX_TUNNEL_CHUNK),
            (MAX_TUNNEL_CHUNK, MAX_TUNNEL_CHUNK),
            (MAX_TUNNEL_CHUNK * 2, 5),
        ]
        await stream.close()
        with pytest.raises(ConnectionError):
            stream.write(b"y")

    asyncio.run(verify())


def test_closing_queues_releases_waiters_in_both_directions():
    async def verify():
        incoming, outgoing = FragmentQueue(), FragmentQueue()
        for offset in range(4):
            await outgoing.put(offset, b"x")
        reads = [asyncio.create_task(incoming.get()) for _ in range(2)]
        write = asyncio.create_task(outgoing.put(4, b"y"))
        await asyncio.sleep(0)
        assert not any(task.done() for task in [*reads, write])
        incoming.close()
        outgoing.close()
        async with asyncio.timeout(1):
            assert await asyncio.gather(*reads) == [None, None]
            with pytest.raises(ConnectionError):
                await write
            assert await outgoing.get() is None

    asyncio.run(verify())
