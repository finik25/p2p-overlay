import asyncio
from dataclasses import replace
import json
from pathlib import Path
import socket
import ssl

import pytest

from overlay.config import NodeConfig, TransportConfig
from overlay.node import Node
from overlay.protocol.codec import decode_payload, encode_payload
from overlay.protocol.frame import (
    HEADER_SIZE,
    MAX_TUNNEL_CHUNK,
    MAX_TUNNEL_DATA_PAYLOAD,
    FrameDecoder,
    MessageType,
    ProtocolError,
    encode_frame,
)
from overlay.protocol.rpc import REQUESTS, Dispatcher, RpcClient, RpcError
from overlay.security.identity import locked_state
from overlay.security.tls import open_secure_stream
from overlay.transport.stream import FramedConnection, TCPStream


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_node(path: Path, *, factory=Node, **options) -> Node:
    path.mkdir()
    return factory(NodeConfig(path, free_port(), TransportConfig(**options)))


def log_rows(node: Node) -> list[dict]:
    return [
        json.loads(line)
        for line in (node.config.state_dir / "events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]


def ping(node: Node) -> dict:
    return {"sender": node.contact, "timestamp_ms": 1000}


async def roundtrip(source: Node, target: Node) -> None:
    connection = await source._connect(
        target.config.host, target.config.port, target.contact["node_id"]
    )
    client = RpcClient(connection, target.contact["node_id"])
    try:
        assert (
            await asyncio.gather(
                *[
                    client.request(
                        MessageType.PING, {**ping(source), "timestamp_ms": stamp}
                    )
                    for stamp in range(4)
                ]
            )
        )[-1]["ping_timestamp_ms"] == 3
    finally:
        await client.close()


async def probe(source: Node, target: Node, wire: bytes, *, eof: bool) -> bytes:
    connection = await source._connect(
        target.config.host, target.config.port, target.contact["node_id"]
    )
    stream = connection.stream
    try:
        stream.write(wire)
        await stream.drain()
        if eof:
            return b""
        received = bytearray()
        async with asyncio.timeout(3):
            try:
                while chunk := await stream.read(1024):
                    received.extend(chunk)
            except ssl.SSLEOFError:
                pass
        return bytes(received)
    finally:
        await connection.close("local_close")


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ("version", "unsupported version or flags"),
        ("flags", "unsupported version or flags"),
        ("type", "unknown message type"),
        ("direction", "invalid message direction"),
        ("partial_header", "truncated frame"),
        ("partial_body", "truncated frame"),
        ("oversize", "payload length exceeds limit"),
        ("cbor", "invalid deterministic CBOR"),
        ("schema", "invalid fields"),
        ("timeout", "read_timeout"),
    ],
)
def test_bad_stream_isolated_from_other_clients(
    tmp_path, mutation, reason, admitted_node
):
    async def scenario():
        server = make_node(
            tmp_path / "server", factory=admitted_node, READ_TIMEOUT_MS=200
        )
        client = make_node(tmp_path / "client", factory=admitted_node)
        try:
            await server.start()
            await client.start()
            wire = bytearray(
                encode_frame(MessageType.PING, bytes(16), encode_payload(ping(client)))
            )
            if mutation == "version":
                wire[0] = 2
            elif mutation == "flags":
                wire[3] = 1
            elif mutation == "type":
                wire[1] = 0xFE
            elif mutation == "direction":
                wire[1] = MessageType.PONG
            elif mutation == "partial_header":
                wire = wire[:10]
            elif mutation in ("partial_body", "timeout"):
                wire = wire[:-1]
            elif mutation == "oversize":
                wire = wire[:HEADER_SIZE]
                wire[20:24] = (65_537).to_bytes(4, "big")
            elif mutation == "cbor":
                wire[24] = 0xFF
            elif mutation == "schema":
                wire = encode_frame(MessageType.PING, bytes(16), encode_payload({}))

            response = await probe(
                client, server, wire, eof=mutation in ("partial_header", "partial_body")
            )
            if mutation in ("cbor", "schema"):
                (frame,) = FrameDecoder().feed(response)
                assert frame.header.type == MessageType.ERROR
                assert frame.header.request_id == bytes(16)
                assert decode_payload(frame.payload)["code"] == "BAD_SCHEMA"
            else:
                assert not response
            await roundtrip(client, server)
        finally:
            await asyncio.gather(server.close(), client.close())
        assert any(row.get("reason") == reason for row in log_rows(server))

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "wire",
    [
        "a161611817",  # non-minimal integer
        "a2616100616101",  # duplicate map key
        "a262616100616201",  # not in length-first order
        "a000",  # trailing item
        "bf616100ff",  # indefinite map
        "a16161c000",  # tagged value
        "a16161f4",  # unsupported simple type
        "a161615affffffff",  # excessive byte string declaration
        "a1616191",  # too many array elements
        "b819",  # too many map entries
        "a16161" + "81" * 8 + "00",  # too deeply nested
        "a1616161ff",  # invalid UTF-8
    ],
)
def test_invalid_cbor_profile(wire):
    with pytest.raises(ProtocolError, match="invalid deterministic CBOR"):
        decode_payload(bytes.fromhex(wire))


def test_tunnel_data_uses_tighter_wire_and_cbor_bounds(monkeypatch):
    data = {
        "data": bytes(MAX_TUNNEL_CHUNK),
        "offset": 2**64 - 1 - MAX_TUNNEL_CHUNK,
        "tunnel_id": bytes(16),
    }
    body = encode_payload(data)
    assert len(body) == MAX_TUNNEL_DATA_PAYLOAD
    header = encode_frame(MessageType.TUNNEL_DATA, bytes(16), body)[:HEADER_SIZE]
    with pytest.raises(ProtocolError, match="payload length"):
        list(FrameDecoder().feed(header[:-4] + (len(body) + 1).to_bytes(4, "big")))
    invalid = encode_payload({**data, "offset": 0, "data": bytes(MAX_TUNNEL_CHUNK + 1)})
    assert len(invalid) <= MAX_TUNNEL_DATA_PAYLOAD
    record = encode_payload({"record": {"signature": bytes(2048)}})
    monkeypatch.setattr(
        "overlay.protocol.codec.cbor2.loads",
        lambda _: pytest.fail("unvalidated CBOR allocation"),
    )
    with pytest.raises(ProtocolError):
        decode_payload(invalid, kind=MessageType.TUNNEL_DATA)
    with pytest.raises(ProtocolError, match="size limit"):
        decode_payload(record, kind=MessageType.STORE_REQUEST)


@pytest.mark.parametrize(
    ("field", "reason"),
    [
        ("request_id", "unexpected RPC response"),
        ("peer", "unexpected RPC peer"),
        ("echo", "unexpected RPC echo"),
    ],
)
def test_t1_10_correlation_checks(tmp_path, field, reason, admitted_node):
    async def scenario():
        source = make_node(tmp_path / "source", factory=admitted_node)
        peer = make_node(tmp_path / "peer", factory=admitted_node)
        completed = asyncio.Event()

        async def handler(reader, writer):
            raw = TCPStream(reader, writer)
            try:
                stream = await open_secure_stream(
                    raw,
                    peer.credentials,
                    server_side=True,
                    expected_peer=source.contact["node_id"],
                    timeout_s=2,
                )
                connection = FramedConnection(
                    stream, peer.config.transport, peer.events, "in", REQUESTS
                )
                request = await connection.read_frame()
                request_id = request.header.request_id
                if field == "request_id":
                    request_id = bytes(byte ^ 0xFF for byte in request_id)
                response = {
                    "responder": source.contact if field == "peer" else peer.contact,
                    "ping_timestamp_ms": 1001 if field == "echo" else 1000,
                    "responder_timestamp_ms": 1002,
                }
                await connection.send_frame(
                    MessageType.PONG, request_id, encode_payload(response)
                )
                await connection.close("local_close")
            finally:
                await raw.close()
                completed.set()

        try:
            await source.start()
            await peer.start()
            async with await asyncio.start_server(handler, "127.0.0.1", 0) as listener:
                host, port = listener.sockets[0].getsockname()
                connection = await source._connect(host, port, peer.contact["node_id"])
                client = RpcClient(connection, peer.contact["node_id"])
                try:
                    with pytest.raises(RpcError, match=reason):
                        await client.request(MessageType.PING, ping(source))
                finally:
                    await client.close()
                await asyncio.wait_for(completed.wait(), 2)
        finally:
            await asyncio.gather(source.close(), peer.close())

    asyncio.run(scenario())


def test_overload_does_not_close_existing_connections(tmp_path, admitted_node):
    async def scenario():
        server = make_node(
            tmp_path / "server", factory=admitted_node, max_connections=1
        )
        source = make_node(tmp_path / "source", factory=admitted_node)
        await server.start()
        await source.start()
        first = RpcClient(
            await source._connect(
                server.config.host, server.config.port, server.contact["node_id"]
            ),
            server.contact["node_id"],
        )
        try:
            await first.request(MessageType.PING, ping(source))
            reader, writer = await asyncio.open_connection(
                server.config.host, server.config.port
            )
            try:
                async with asyncio.timeout(2):
                    try:
                        assert await reader.read(1) == b""
                    except ConnectionResetError:
                        pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionResetError:
                    pass
            await first.request(MessageType.PING, ping(source))
        finally:
            await first.close()
            await asyncio.gather(server.close(), source.close())
        assert any(row.get("reason") == "connection_limit" for row in log_rows(server))

    asyncio.run(scenario())


def test_write_timeout_closes_only_its_connection(tmp_path):
    async def scenario():
        node = make_node(tmp_path / "node")

        class StalledStream:
            wire = encode_frame(MessageType.PING, bytes(16), encode_payload(ping(node)))
            closed = False

            async def read(self, size):
                data, self.wire = self.wire[:size], self.wire[size:]
                return data

            def write(self, data):
                assert data[1] == MessageType.PONG

            async def drain(self):
                await asyncio.Future()

            async def close(self):
                self.closed = True

        stream = StalledStream()
        connection = FramedConnection(
            stream,
            replace(node.config.transport, WRITE_TIMEOUT_MS=20),
            node.events,
            "in",
            REQUESTS,
        )
        try:
            async with asyncio.timeout(2):
                await Dispatcher({MessageType.PING: node._ping}).serve(connection)
            assert stream.closed
            assert any(row.get("reason") == "write_timeout" for row in log_rows(node))
        finally:
            await node.close()

    asyncio.run(scenario())


def test_state_lock_blocks_concurrent_writer(tmp_path):
    with locked_state(tmp_path):
        with pytest.raises(OSError), locked_state(tmp_path):
            pytest.fail("the state directory was acquired twice")
    with locked_state(tmp_path):
        pass


def test_oversize_header_never_reads_body(tmp_path):
    async def scenario():
        class HeaderOnly:
            async def read(self, size):
                assert size == HEADER_SIZE
                return (
                    bytes.fromhex("01010000") + bytes(16) + (65_537).to_bytes(4, "big")
                )

        node = make_node(tmp_path / "node")
        connection = FramedConnection(
            HeaderOnly(), node.config.transport, node.events, "in", REQUESTS
        )
        try:
            with pytest.raises(ProtocolError, match="payload length"):
                await connection.read_frame()
        finally:
            await node.close()

    asyncio.run(scenario())
