"""Bounded TCP listener and mutual TLS for every network RPC."""

import asyncio
from collections.abc import Awaitable, Callable
from uuid import uuid4

from ..config import NodeConfig, TransportConfig
from ..metrics import Events
from ..protocol.frame import MessageType
from ..security.tls import HandshakeError, TLSCredentials, TLSStream, open_secure_stream
from .impairment import ImpairmentController
from .stream import FramedConnection, TCPStream


_READER_LIMIT = 16_384


class TCPListener:
    def __init__(
        self,
        config: NodeConfig,
        events: Events,
        allowed_types: frozenset[MessageType],
        handle: Callable[[FramedConnection], Awaitable[None]],
        *,
        credentials: TLSCredentials,
        impairment: ImpairmentController | None = None,
    ) -> None:
        self.config = config
        self.events = events
        self.allowed_types = allowed_types
        self.handle = handle
        self.credentials = credentials
        self.impairment = impairment
        self.tasks: dict[asyncio.Task, TCPStream] = {}
        self.server: asyncio.Server | None = None
        self._closing = False

    async def start(self) -> None:
        self.server = await asyncio.start_server(
            self._accept,
            self.config.host,
            self.config.port,
            limit=_READER_LIMIT,
            backlog=self.config.transport.max_connections,
        )
        self.events.emit("listen", host=self.config.host, port=self.config.port)

    def _accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._closing:
            writer.transport.abort()
            return
        if len(self.tasks) >= self.config.transport.max_connections:
            writer.transport.abort()
            self.events.emit(
                "connection_closed",
                level="WARNING",
                direction="in",
                connection_id=uuid4().hex,
                reason="connection_limit",
            )
            return
        stream = TCPStream(reader, writer)
        connection_id = uuid4().hex
        self.events.emit(
            "connection_accepted",
            direction="in",
            connection_id=connection_id,
            result="ok",
        )
        task = asyncio.create_task(self._serve(stream, connection_id))
        self.tasks[task] = stream
        task.add_done_callback(self.tasks.pop)

    async def _serve(self, stream: TCPStream, connection_id: str) -> None:
        stream_factory = None
        if self.impairment is not None and self.impairment.config.active:
            stream_factory = lambda raw, peer: self._wrap_stream(  # noqa: E731
                raw, peer.node_id, connection_id
            )
        try:
            tls = await open_secure_stream(
                stream,
                self.credentials,
                server_side=True,
                expected_peer=None,
                timeout_s=self.config.transport.handshake_timeout_ms / 1000,
                stream_factory=stream_factory,
            )
        except HandshakeError as exc:
            self.events.emit(
                "handshake_rejected",
                level="WARNING",
                direction="in",
                connection_id=connection_id,
                reason=str(exc),
            )
            await stream.close()
            self.events.emit(
                "connection_closed",
                direction="in",
                connection_id=connection_id,
                reason=str(exc),
            )
            return
        except asyncio.CancelledError:
            await stream.close()
            raise
        connection = _authenticated_connection(
            tls,
            self.config.transport,
            self.events,
            "in",
            self.allowed_types,
            connection_id,
        )
        try:
            await self.handle(connection)
        finally:
            await connection.close("shutdown")

    def _wrap_stream(self, stream, peer_id: bytes, connection_id: str):
        if self.impairment is None:
            return stream
        return self.impairment.wrap(
            stream,
            self.events,
            direction="out",
            connection_id=connection_id,
            local_id=self.credentials.admission.node_id,
            peer_id=peer_id,
        )

    async def close(self) -> None:
        self._closing = True
        if self.server is not None:
            self.server.close()
        tasks = self.tasks.copy()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(stream.close() for stream in tasks.values()))
        if self.server is not None:
            try:
                async with asyncio.timeout(1):
                    await self.server.wait_closed()
            except TimeoutError:
                self.events.emit("listener_close_timeout", level="WARNING")


async def dial(
    host: str,
    port: int,
    config: TransportConfig,
    events: Events,
    allowed_types: frozenset[MessageType],
    *,
    credentials: TLSCredentials,
    expected_peer: bytes,
    impairment: ImpairmentController | None = None,
) -> FramedConnection:
    if host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid loopback endpoint")
    attempt_id = uuid4().hex
    events.emit(
        "connection_attempt",
        direction="out",
        connection_id=attempt_id,
        host=host,
        port=port,
    )
    try:
        async with asyncio.timeout(config.CONNECT_TIMEOUT_MS / 1000):
            reader, writer = await asyncio.open_connection(
                host, port, limit=_READER_LIMIT
            )
    except (OSError, TimeoutError) as exc:
        reason = "connect_timeout" if isinstance(exc, TimeoutError) else "connect_error"
        events.emit(
            "connection_failed",
            level="WARNING",
            direction="out",
            connection_id=attempt_id,
            reason=reason,
            result="failed",
        )
        raise
    stream = TCPStream(reader, writer)
    stream_factory = None
    if impairment is not None and impairment.config.active:
        stream_factory = lambda raw, peer: impairment.wrap(  # noqa: E731
            raw,
            events,
            direction="out",
            connection_id=attempt_id,
            local_id=credentials.admission.node_id,
            peer_id=peer.node_id,
        )
    try:
        tls = await open_secure_stream(
            stream,
            credentials,
            server_side=False,
            expected_peer=expected_peer,
            timeout_s=config.handshake_timeout_ms / 1000,
            stream_factory=stream_factory,
        )
    except HandshakeError as exc:
        events.emit(
            "handshake_rejected",
            level="WARNING",
            direction="out",
            connection_id=attempt_id,
            reason=str(exc),
        )
        await stream.close()
        raise
    except asyncio.CancelledError:
        await stream.close()
        raise
    connection = _authenticated_connection(
        tls, config, events, "out", allowed_types, attempt_id
    )
    connection.log("connection_opened", result="ok")
    return connection


def _authenticated_connection(
    stream: TLSStream,
    config: TransportConfig,
    events: Events,
    side: str,
    allowed_types: frozenset[MessageType],
    connection_id: str,
) -> FramedConnection:
    peer = stream.peer
    connection = FramedConnection(
        stream,
        config,
        events,
        side,
        allowed_types,
        peer_id=peer.node_id,
        connection_id=connection_id,
    )
    connection.log(
        "tls_handshake",
        peer_id=peer.node_id.hex(),
        tls_version=peer.version,
        cipher=peer.cipher,
    )
    return connection
