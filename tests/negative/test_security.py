import asyncio
from contextlib import suppress
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import socket
import ssl

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
import pytest

from overlay.config import DhtConfig, NodeConfig, TransportConfig
from overlay.node import Node
from overlay.protocol.codec import encode_payload
from overlay.protocol.frame import MessageType, encode_frame
from overlay.protocol.rpc import RemoteRpcError, RpcClient
from overlay.security.certificates import (
    Admission,
    admission_signing_bytes,
    create_certificate,
    issue_admission,
)
from overlay.security.identity import load_identity, node_id_from_public_key
from overlay.security.tls import (
    HandshakeError,
    TLSStream,
    _context,
    _receive_admission,
    _send_admission,
    open_secure_stream,
)


def _other(data):
    return bytes([data[0] ^ 1]) + data[1:]


async def _open(stream, credentials, *, server_side, expected_peer=None):
    try:
        return await open_secure_stream(
            stream,
            credentials,
            server_side=server_side,
            expected_peer=expected_peer,
            timeout_s=2,
        )
    except HandshakeError:
        await stream.close()
        raise


async def _connected_pair(client, server, memory_pair):
    left, right = memory_pair()
    secure_left, secure_right = await asyncio.gather(
        _open(left, client, server_side=False, expected_peer=server.admission.node_id),
        _open(right, server, server_side=True, expected_peer=client.admission.node_id),
    )
    return left, right, secure_left, secure_right


@pytest.mark.parametrize("interrupt", ["cancel", "io_error"])
def test_interrupted_tls_write_cannot_redrain_consumed_plaintext(
    tls_credentials, memory_pair, interrupt
):
    async def verify():
        left, _, sender, receiver = await _connected_pair(
            tls_credentials("a"), tls_credentials("b"), memory_pair
        )
        flushing = asyncio.Event()

        async def blocked():
            flushing.set()
            if interrupt == "cancel":
                await asyncio.Future()
            raise ConnectionResetError()

        left.drain = blocked
        sender.write(b"unit message")
        writing = asyncio.create_task(sender.drain())
        try:
            async with asyncio.timeout(2):
                await flushing.wait()
                assert await receiver.read(32) == b"unit message"
                if interrupt == "cancel":
                    writing.cancel()
                with pytest.raises(
                    asyncio.CancelledError
                    if interrupt == "cancel"
                    else ConnectionResetError
                ):
                    await writing
                with pytest.raises(ConnectionAbortedError):
                    await sender.drain()
                assert left.closed and not sender._pending
                assert sender._ssl is sender._input is sender._output is None
        finally:
            await asyncio.gather(sender.close(), receiver.close())

    asyncio.run(verify())


@pytest.mark.parametrize(
    ("invalid", "reason"),
    [
        ("ticket", "admission_ticket"),
        ("run", "admission_run"),
        ("pin", "admission_pin"),
        ("expired", "certificate_time"),
        ("certificate_owner", "certificate_identity"),
        ("length", "admission_size"),
    ],
)
def test_bad_admission_stops_before_server_hello(
    tls_credentials, memory_pair, invalid, reason
):
    async def verify():
        client, server = tls_credentials("client"), tls_credentials("server")
        left, right = memory_pair()
        admission = client.admission
        pin = admission.node_id
        if invalid == "ticket":
            admission = replace(admission, ticket=_other(admission.ticket))
        elif invalid == "run":
            admission = replace(admission, run_id=_other(admission.run_id))
        elif invalid == "pin":
            pin = _other(pin)
        elif invalid in ("expired", "certificate_owner"):
            issuer = Ed25519PrivateKey.generate()
            server = replace(server, authority=issuer.public_key())
            identity = Ed25519PrivateKey.generate()
            then = datetime.now(timezone.utc)
            if invalid == "expired":
                then -= timedelta(days=31)
            der = create_certificate(identity, now=then).public_bytes(Encoding.DER)
            node_id = node_id_from_public_key(identity.public_key().public_bytes_raw())
            if invalid == "expired":
                admission = issue_admission(
                    issuer, admission.run_id, der, expected_peer=node_id, now=then
                )
                pin = node_id
            else:
                signature = issuer.sign(
                    admission_signing_bytes(admission.run_id, pin, der)
                )
                admission = Admission(admission.run_id, pin, der, signature)
        if invalid == "length":
            left.write((4097).to_bytes(2, "big"))
        else:
            await _send_admission(left, admission)
        try:
            with pytest.raises(HandshakeError, match=reason):
                await _open(right, server, server_side=True, expected_peer=pin)
            assert not right.writes
        finally:
            await asyncio.gather(left.close(), right.close())

    asyncio.run(verify())


@pytest.mark.parametrize("invalid", ["other_certificate", "no_certificate", "tls_1_2"])
def test_handshake_refuses_invalid_certificate_or_version(
    tls_credentials, memory_pair, invalid
):
    async def verify():
        client, server, other = (
            tls_credentials(label) for label in ("client", "server", "other")
        )
        left, right = memory_pair()

        async def incompatible_peer():
            try:
                await _send_admission(left, client.admission)
                peer = await _receive_admission(left)
                if invalid == "no_certificate":
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.minimum_version = context.maximum_version = (
                        ssl.TLSVersion.TLSv1_3
                    )
                    context.load_verify_locations(
                        cadata=ssl.DER_cert_to_PEM_cert(peer.cert_der)
                    )
                else:
                    context = _context(
                        other if invalid == "other_certificate" else client,
                        peer,
                        server_side=False,
                    )
                if invalid == "tls_1_2":
                    context.minimum_version = context.maximum_version = (
                        ssl.TLSVersion.TLSv1_2
                    )
                stream = TLSStream(left, context, server_side=False)
                async with asyncio.timeout(2):
                    await stream._authenticate(peer)
            finally:
                await left.close()

        result, rejected = await asyncio.gather(
            incompatible_peer(),
            _open(
                right, server, server_side=True, expected_peer=client.admission.node_id
            ),
            return_exceptions=True,
        )
        assert isinstance(rejected, HandshakeError), (result, rejected)
        assert str(rejected) in ("tls_handshake", "tls_peer_certificate")

    asyncio.run(verify())


def test_leaf_pin_is_exact_even_for_same_ed25519_key(tls_credentials, memory_pair):
    async def verify():
        local, peer = tls_credentials("local"), tls_credentials("peer")
        raw, _ = memory_pair()
        context = _context(local, peer.admission, server_side=False)
        same_key = load_identity(peer.key_path.parents[1])
        renewed = create_certificate(same_key).public_bytes(Encoding.DER)
        assert renewed != peer.admission.cert_der
        stream = TLSStream(raw, context, server_side=False)

        class CompletedHandshake:
            session_reused = False

            def do_handshake(self):
                pass

            def getpeercert(self, *, binary_form):
                assert binary_form
                return renewed

            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        stream._ssl = CompletedHandshake()
        try:
            with pytest.raises(HandshakeError, match="certificate_pin"):
                await stream._authenticate(peer.admission)
            with pytest.raises(HandshakeError, match="handshake_required"):
                stream.write(b"locally generated test message")
        finally:
            await stream.close()

    asyncio.run(verify())


def test_corrupt_handshake_does_not_open_server_stream(tls_credentials, memory_pair):
    async def verify():
        client, server = tls_credentials("client"), tls_credentials("server")
        left, right = memory_pair()
        changed = False

        def corrupt_client_hello(data):
            nonlocal changed
            if not changed and data.startswith(b"\x16\x03") and len(data) >= 43:
                changed = True
                # TLS record header, handshake header, and legacy_version precede ClientHello.random.
                return data[:11] + _other(data[11:])
            return data

        left.transform = corrupt_client_hello
        initiator, listener = await asyncio.gather(
            _open(
                left, client, server_side=False, expected_peer=server.admission.node_id
            ),
            _open(
                right, server, server_side=True, expected_peer=client.admission.node_id
            ),
            return_exceptions=True,
        )
        assert changed
        assert isinstance(listener, HandshakeError), (initiator, listener)
        if isinstance(initiator, TLSStream):
            await initiator.close()

    asyncio.run(verify())


@pytest.mark.parametrize(
    "mode", ["corrupt_ciphertext", "repeat_in_session", "repeat_in_fresh_session"]
)
def test_unacceptable_tls_record_is_not_delivered(tls_credentials, memory_pair, mode):
    async def verify():
        client, server = tls_credentials("client"), tls_credentials("server")
        left, _, sender, receiver = await _connected_pair(client, server, memory_pair)
        data = b"unique synthetic content under TLS"
        offset = len(left.writes)
        try:
            if mode == "corrupt_ciphertext":
                left.transform = lambda wire: wire[:-1] + _other(wire[-1:])
            sender.write(data)
            await sender.drain()
            (record,) = left.writes[offset:]
            assert record[0] == 23 and data not in record
            if mode == "corrupt_ciphertext":
                with pytest.raises(ssl.SSLError):
                    await asyncio.wait_for(receiver.read(len(data)), 2)
                return
            assert await asyncio.wait_for(receiver.read(len(data)), 2) == data
            if mode == "repeat_in_session":
                left.write(record)
                with pytest.raises(ssl.SSLError):
                    await asyncio.wait_for(receiver.read(len(data)), 2)
            else:
                later, _, next_sender, next_receiver = await _connected_pair(
                    client, server, memory_pair
                )
                try:
                    later.write(record)
                    with pytest.raises(ssl.SSLError):
                        await asyncio.wait_for(next_receiver.read(len(data)), 2)
                finally:
                    await asyncio.gather(next_sender.close(), next_receiver.close())
        finally:
            await asyncio.gather(sender.close(), receiver.close())

    asyncio.run(verify())


def test_pre_finished_application_record_cannot_be_accepted_as_early_data(
    tls_credentials, memory_pair
):
    async def verify():
        client, server = tls_credentials("client"), tls_credentials("server")
        first, _, sender, receiver = await _connected_pair(client, server, memory_pair)
        try:
            assert (
                sender._ssl.session is not None and not sender._ssl.session.has_ticket
            )
            sender.write(b"synthetic early-data regression marker")
            await sender.drain()
            record = first.writes[-1]
        finally:
            await asyncio.gather(sender.close(), receiver.close())

        left, right = memory_pair()
        inserted = False

        def prepend_before_finished(data):
            nonlocal inserted
            if not inserted and data.startswith(b"\x16\x03"):
                inserted = True
                return data + record
            return data

        left.transform = prepend_before_finished
        initiator, listener = await asyncio.gather(
            _open(
                left, client, server_side=False, expected_peer=server.admission.node_id
            ),
            _open(
                right, server, server_side=True, expected_peer=client.admission.node_id
            ),
            return_exceptions=True,
        )
        assert inserted
        assert isinstance(listener, HandshakeError), (initiator, listener)
        if isinstance(initiator, TLSStream):
            await initiator.close()

    asyncio.run(verify())


def _port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _config(path):
    return NodeConfig(
        path,
        _port(),
        TransportConfig(handshake_timeout_ms=750),
        dht=DhtConfig(first_seed=True),
    )


def test_production_facade_restricts_unencrypted_tunnel_stream(tmp_path, admitted_node):
    async def verify():
        node = admitted_node(_config(tmp_path))
        try:
            with pytest.raises(ValueError, match="I05 test mode"):
                node.get_tunnel_stream(bytes(16))
        finally:
            await node.close()

    asyncio.run(verify())


def test_node_requires_admission_before_listening(tmp_path):
    async def verify():
        node = Node(_config(tmp_path))
        try:
            with pytest.raises(ValueError, match="mutual TLS"):
                await node.start()
            assert node.listener is None
        finally:
            await node.close()

    asyncio.run(verify())


def test_real_listener_drops_open_rpc_without_dispatch(tmp_path, admitted_node):
    async def verify():
        server = admitted_node(_config(tmp_path / "server"))
        other = admitted_node(_config(tmp_path / "other"))
        try:
            await server.start()
            reader, writer = await asyncio.open_connection(
                server.config.host, server.config.port
            )
            try:
                writer.write(
                    encode_frame(
                        MessageType.PING,
                        bytes(16),
                        encode_payload(
                            {
                                "sender": other.contact,
                                "timestamp_ms": 1000,
                            }
                        ),
                    )
                )
                await writer.drain()
                writer.write_eof()
                async with asyncio.timeout(2):
                    with suppress(ConnectionResetError):
                        assert await reader.read(1) == b""
            finally:
                writer.close()
                with suppress(ConnectionResetError):
                    await writer.wait_closed()
            assert server.get_network_state()["contact_count"] == 0
            events = [
                json.loads(row)
                for row in (server.config.state_dir / "events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            assert any(row["event"] == "handshake_rejected" for row in events)
            assert not any(
                row["event"] in ("tls_handshake", "frame_received", "frame_sent")
                for row in events
            )
        finally:
            await asyncio.gather(server.close(), other.close())

    asyncio.run(verify())


def test_valid_member_must_not_announce_another_sender(tmp_path, admitted_node):
    async def verify():
        server, client, other = [
            admitted_node(_config(tmp_path / label))
            for label in ("server", "client", "other")
        ]
        try:
            await server.start()
            await client.start()
            connection = await client._connect(
                server.config.host, server.config.port, server.contact["node_id"]
            )
            rpc = RpcClient(connection, server.contact["node_id"])
            try:
                with pytest.raises(RemoteRpcError, match="BAD_PEER"):
                    await rpc.request(
                        MessageType.PING,
                        {"sender": other.contact, "timestamp_ms": 1000},
                    )
            finally:
                await rpc.close()
            assert server.get_network_state()["contact_count"] == 0
        finally:
            await asyncio.gather(server.close(), client.close(), other.close())

    asyncio.run(verify())
