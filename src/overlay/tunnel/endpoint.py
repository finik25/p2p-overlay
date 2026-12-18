"""Capabilities supplied to the application at a confirmed tunnel endpoint."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from ..config import TransportConfig
from ..metrics import Events
from ..protocol.frame import ProtocolError
from ..protocol.schemas import ERROR, SESSION_OK, SESSION_OPEN
from ..security.tls import TLSCredentials, open_end_to_end_stream
from ..transport.stream import FramedConnection
from .circuit import Circuit, State, TunnelManager


@dataclass(frozen=True, slots=True)
class MessageEndpoint:
    tunnel_id: bytes
    source_id: bytes
    destination_id: bytes
    open: Callable[[], Awaitable[FramedConnection]]
    close: Callable[[], Awaitable[None]]
    fail: Callable[[], None]
    recover: Callable[[], Awaitable["MessageEndpoint"]]
    wait_closed: Callable[[], Awaitable[bool]]


def bind_endpoint(
    circuit: Circuit,
    server_side: bool,
    tunnels: TunnelManager,
    credentials: TLSCredentials,
    config: TransportConfig,
    events: Events,
) -> MessageEndpoint:
    source, destination = circuit.route.ids[0], circuit.route.ids[-1]
    local, peer = (destination, source) if server_side else (source, destination)
    if local != credentials.admission.node_id or circuit.stream is None:
        raise ProtocolError("BAD_PEER", "invalid E2E role")
    raw = circuit.stream

    async def authenticate() -> FramedConnection:
        stream = await open_end_to_end_stream(
            raw,
            credentials,
            server_side=server_side,
            expected_peer=peer,
            timeout_s=config.handshake_timeout_ms / 1000,
        )
        events.tunnel(
            "e2e_handshake",
            circuit.tunnel_id,
            peer_id=stream.peer.node_id.hex(),
            tls_version=stream.peer.version,
            role="destination" if server_side else "origin",
        )
        allowed = {SESSION_OPEN} if server_side else {SESSION_OK, ERROR}
        return FramedConnection(
            stream,
            config,
            events,
            "e2e_in" if server_side else "e2e_out",
            frozenset(allowed),
            peer_id=stream.peer.node_id,
        )

    async def open_channel() -> FramedConnection:
        async with circuit.e2e_lock:
            if circuit.state is not State.ACTIVE:
                raise ConnectionError("E2E tunnel closed")
            if circuit.e2e_connection is None:
                connection = await authenticate()
                if circuit.state is not State.ACTIVE:
                    await connection.close("tunnel_closed_during_handshake")
                    raise ConnectionError("E2E tunnel closed")
                circuit.e2e_connection = connection
            return circuit.e2e_connection

    async def recover() -> MessageEndpoint:
        replacement = await tunnels.recover(circuit)
        return bind_endpoint(
            replacement, server_side, tunnels, credentials, config, events
        )

    return MessageEndpoint(
        circuit.tunnel_id,
        source,
        destination,
        open_channel,
        raw.close,
        lambda: tunnels.fail(circuit),
        recover,
        circuit.dead.wait,
    )
