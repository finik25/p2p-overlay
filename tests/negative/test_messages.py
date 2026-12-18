import asyncio
import json
import ssl
from types import SimpleNamespace

import pytest

from overlay.app.history import MessageHistory
from overlay.app.messages import Messages, _exchange, _write
from overlay.config import TransportConfig
from overlay.metrics import Events
from overlay.protocol.frame import ProtocolError
from overlay.protocol.rpc import RemoteRpcError
from overlay.protocol.schemas import APP_ACK, APP_MESSAGE, SESSION_OK, SESSION_OPEN
from overlay.security.tls import HandshakeError
from overlay.tunnel.endpoint import bind_endpoint
from overlay.tunnel.circuit import State


def _endpoints(tmp_path, credentials, memory_pair, *, wrong_role=None):
    left, right = memory_pair()
    sender, receiver = credentials("sender"), credentials("receiver")
    ids = (sender.admission.node_id, receiver.admission.node_id)
    common = {
        "tunnel_id": b"T" * 16,
        "dead": asyncio.Event(),
        "state": State.ACTIVE,
        "e2e_connection": None,
    }
    configs = TransportConfig(READ_TIMEOUT_MS=1200)
    events = Events(tmp_path / "events.jsonl", ids[0], "INFO")
    out = Messages(None, MessageHistory(tmp_path / "out.sqlite"), events)
    inbox = Messages(None, MessageHistory(tmp_path / "in.sqlite"), events)

    def bind(left, right):
        source_route = destination_route = ids
        if wrong_role:
            stranger = credentials("stranger").admission.node_id
            if wrong_role == "source":
                destination_route = (stranger, ids[1])
            else:
                source_route = (ids[0], stranger)
        a = SimpleNamespace(
            **common,
            route=SimpleNamespace(ids=source_route),
            stream=left,
            e2e_lock=asyncio.Lock(),
        )
        b = SimpleNamespace(
            **common,
            route=SimpleNamespace(ids=destination_route),
            stream=right,
            e2e_lock=asyncio.Lock(),
        )
        return (
            bind_endpoint(a, False, None, sender, configs, events),
            bind_endpoint(b, True, None, receiver, configs, events),
        )

    return left, right, out, inbox, events, bind


@pytest.mark.parametrize("role", ["source", "destination"])
def test_inner_tls_pins_both_route_endpoints(
    tmp_path, tls_credentials, memory_pair, role
):
    async def verify():
        left, right, out, inbox, events, bind = _endpoints(
            tmp_path, tls_credentials, memory_pair, wrong_role=role
        )
        a, b = bind(left, right)

        async def open_or_close(endpoint, pipe):
            try:
                return await endpoint.open()
            except HandshakeError:
                await pipe.close()
                raise

        try:
            results = await asyncio.gather(
                open_or_close(a, left),
                open_or_close(b, right),
                return_exceptions=True,
            )
            rejected = results[1 if role == "source" else 0]
            assert (
                isinstance(rejected, HandshakeError)
                and str(rejected) == "admission_pin"
            )
            assert inbox.history.snapshot()["incoming"] == []
        finally:
            await asyncio.gather(
                left.close(), right.close(), out.close(), inbox.close()
            )
            events.close()

    asyncio.run(verify())


def test_sender_rejects_mismatched_destination_before_open(
    tmp_path, tls_credentials, memory_pair
):
    async def verify():
        left, right, out, inbox, events, bind = _endpoints(
            tmp_path, tls_credentials, memory_pair
        )
        a, _ = bind(left, right)
        try:
            with pytest.raises(ProtocolError, match="destination differs"):
                await out.send(bytes(32), "unit text", circuit=a)
            assert not left.writes
            assert out.history.snapshot()["outgoing"][0]["status"] == "pending"
        finally:
            await asyncio.gather(
                left.close(), right.close(), out.close(), inbox.close()
            )
            events.close()

    asyncio.run(verify())


def test_e2e_opening_parser_rejects_message_from_header_alone(
    tmp_path, tls_credentials, memory_pair
):
    async def verify():
        left, right, out, inbox, events, bind = _endpoints(
            tmp_path, tls_credentials, memory_pair
        )
        a, b = bind(left, right)
        try:
            sender, receiver = await asyncio.gather(a.open(), b.open())
            try:
                # Only a local decoder input. No payload is supplied.
                header = (
                    bytes((1, APP_MESSAGE, 0, 0)) + bytes(16) + (100).to_bytes(4, "big")
                )
                with pytest.raises(ProtocolError, match="direction"):
                    list(receiver.decoder.feed(header))
            finally:
                await asyncio.gather(
                    sender.close("finished"), receiver.close("finished")
                )
        finally:
            await asyncio.gather(
                left.close(), right.close(), out.close(), inbox.close()
            )
            events.close()

    asyncio.run(verify())


@pytest.mark.parametrize("invalid", ["binding", "session", "conflict"])
def test_authenticated_inner_messages_check_session_and_conflicting_replay(
    tmp_path, tls_credentials, memory_pair, invalid
):
    async def verify():
        left, right, out, inbox, events, bind = _endpoints(
            tmp_path, tls_credentials, memory_pair
        )
        a, b = bind(left, right)
        try:
            inbox.listen(b)
            connection = await a.open()
            try:
                session_id = b"S" * 16
                opening = out._binding(a, session_id)
                if invalid == "binding":
                    await _write(
                        connection,
                        SESSION_OPEN,
                        bytes(16),
                        {**opening, "tunnel_id": bytes(16)},
                    )
                    assert await connection.read_frame() is None
                else:
                    await _exchange(connection, SESSION_OPEN, opening, SESSION_OK)
                    body = {
                        "session_id": session_id,
                        "message_id": bytes(16),
                        "text": "message",
                    }
                    if invalid == "session":
                        await _write(
                            connection,
                            APP_MESSAGE,
                            bytes(16),
                            {**body, "session_id": bytes(16)},
                        )
                        assert await connection.read_frame() is None
                    else:
                        assert (
                            await _exchange(connection, APP_MESSAGE, body, APP_ACK)
                        )["status"] == "delivered"
                        with pytest.raises(RemoteRpcError, match="CONFLICT"):
                            await _exchange(
                                connection,
                                APP_MESSAGE,
                                {**body, "text": "other"},
                                APP_ACK,
                            )
            finally:
                await connection.close("test_complete")
            rows = inbox.history.snapshot()["incoming"]
            assert [row["text"] for row in rows] == (
                ["message"] if invalid == "conflict" else []
            )
        finally:
            await asyncio.gather(
                left.close(), right.close(), out.close(), inbox.close()
            )
            events.close()

    asyncio.run(verify())


@pytest.mark.parametrize("fresh", [False, True])
def test_inner_tls_rejects_replayed_ciphertext(
    tmp_path, tls_credentials, memory_pair, fresh
):
    async def verify():
        left, right, out, inbox, events, bind = _endpoints(
            tmp_path, tls_credentials, memory_pair
        )
        a, b = bind(left, right)
        try:
            inbox.listen(b)
            connection = await a.open()
            session_id = b"S" * 16
            await _exchange(
                connection, SESSION_OPEN, out._binding(a, session_id), SESSION_OK
            )
            start = len(left.writes)
            body = {
                "session_id": session_id,
                "message_id": bytes(16),
                "text": "controlled payload",
            }
            await _exchange(connection, APP_MESSAGE, body, APP_ACK)
            (record,) = left.writes[start:]
            try:
                if fresh:
                    await connection.close("test_complete")
                    left, right = memory_pair()
                    a, b = bind(left, right)
                    inbox.listen(b)
                    connection = await a.open()
                    await _exchange(
                        connection, SESSION_OPEN, out._binding(a, b"Z" * 16), SESSION_OK
                    )
                left.write(record)
                with pytest.raises(ssl.SSLEOFError):
                    await connection.read_frame()
                assert len(inbox.history.snapshot()["incoming"]) == 1
                rows = (
                    (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
                )
                assert any(
                    row["event"] == "e2e_closed" and row["reason"] == "SSLError"
                    for row in map(json.loads, rows)
                )
            finally:
                await connection.close("test_complete")
        finally:
            await asyncio.gather(
                left.close(), right.close(), out.close(), inbox.close()
            )
            events.close()

    asyncio.run(verify())
