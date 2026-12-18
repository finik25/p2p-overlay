"""Dispatch and correlate requests within one framed connection."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from secrets import token_bytes
import ssl

from ..transport.stream import FramedConnection
from .codec import decode_payload, encode_payload
from .frame import Frame, MessageType, ProtocolError
from .schemas import (
    ERROR,
    FIND_NODE_REQUEST,
    PING,
    RESPONSE_TYPES,
    STORE_REQUEST,
    TUNNEL_TYPES,
    validate_payload,
)


REQUESTS = frozenset(RESPONSE_TYPES)
RESPONSES = frozenset(RESPONSE_TYPES.values()) | {ERROR}
Handler = Callable[[dict], Awaitable[dict]]


class RpcError(Exception):
    pass


class RemoteRpcError(RpcError):
    """A correlated ERROR sent by a responding peer."""


class Dispatcher:
    def __init__(
        self,
        handlers: dict[MessageType, Handler],
        tunnel: Callable[[FramedConnection, Frame], Awaitable[None]] | None = None,
    ) -> None:
        self.handlers = handlers
        self.tunnel = tunnel

    async def serve(self, connection: FramedConnection) -> None:
        reason = "peer_eof"
        phase = "read"
        first = True
        try:
            while (frame := await connection.read_frame()) is not None:
                kind, request_id = frame.header.type, frame.header.request_id
                try:
                    if kind in TUNNEL_TYPES:
                        if not first or self.tunnel is None:
                            raise ProtocolError(
                                "BAD_FRAME", "tunnel requires a dedicated connection"
                            )
                        await self.tunnel(connection, frame)
                        return
                    if first:
                        first = False
                        connection.decoder.allowed_types = frozenset(self.handlers)
                    body = decode_frame_payload(frame)
                    if (
                        connection.peer_id is not None
                        and "sender" in body
                        and body["sender"]["node_id"] != connection.peer_id
                    ):
                        raise ProtocolError(
                            "BAD_PEER", "sender does not match authenticated peer"
                        )
                    reply = await self.handlers[kind](body)
                except ProtocolError as exc:
                    connection.received(frame, exc.code)
                    reason = str(exc)
                    connection.log(
                        "protocol_error", level="WARNING", code=exc.code, reason=reason
                    )
                    phase = "write"
                    if connection.config.MAX_FRAME_PAYLOAD >= 64:
                        await connection.send_frame(
                            ERROR,
                            request_id,
                            encode_payload(
                                {"code": exc.code, "message": "request rejected"}
                            ),
                        )
                    break
                connection.received(frame, "ok")
                response = RESPONSE_TYPES[kind]
                validate_payload(response, reply)
                phase = "write"
                await connection.send_frame(response, request_id, encode_payload(reply))
                phase = "read"
        except asyncio.CancelledError:
            reason = "shutdown"
            raise
        except (ProtocolError, TimeoutError, OSError) as exc:
            reason = _log_failure(connection, exc, phase)
        finally:
            await connection.close(reason)


def decode_frame_payload(frame: Frame) -> dict:
    body = decode_payload(frame.payload, kind=frame.header.type)
    validate_payload(frame.header.type, body)
    return body


def _log_failure(connection: FramedConnection, exc: Exception, phase: str) -> str:
    if isinstance(exc, TimeoutError):
        reason = f"{phase}_timeout"
        connection.log("timeout", level="WARNING", reason=reason)
    elif isinstance(exc, ProtocolError):
        reason = str(exc)
        connection.log("protocol_error", level="WARNING", code=exc.code, reason=reason)
    elif isinstance(exc, ssl.SSLError):
        reason = "tls_record_error"
        connection.log("connection_error", level="WARNING", reason=reason)
    else:
        reason = "connection_error"
        connection.log("connection_error", level="WARNING", reason=reason)
    return reason


@dataclass(slots=True)
class _Pending:
    kind: MessageType
    expected: dict
    future: asyncio.Future


class RpcClient:
    def __init__(self, connection: FramedConnection, expected_peer: bytes) -> None:
        self.connection = connection
        self.expected_peer = expected_peer
        self.pending: dict[bytes, _Pending] = {}
        self.reader = asyncio.create_task(self._receive())

    async def request(self, kind: MessageType, body: dict) -> dict:
        if self.reader.done() or self.connection.closed:
            raise RpcError("connection closed")
        if len(self.pending) >= self.connection.config.max_pending_rpc:
            raise RpcError("pending RPC limit")
        validate_payload(kind, body)
        response_type = RESPONSE_TYPES[kind]
        if kind == PING:
            expected = {"ping_timestamp_ms": body["timestamp_ms"]}
        elif kind == FIND_NODE_REQUEST:
            expected = {"target_node_id": body["target_node_id"]}
        else:
            expected = {"key": body["key"]}
            if kind == STORE_REQUEST:
                expected["sequence_number"] = body["record"]["sequence_number"]
        request_id = token_bytes(16)
        while request_id in self.pending:
            request_id = token_bytes(16)
        future = asyncio.get_running_loop().create_future()
        self.pending[request_id] = _Pending(response_type, expected, future)
        config = self.connection.config
        timeout = config.PING_TIMEOUT_MS if kind == PING else config.READ_TIMEOUT_MS
        phase = "write"
        try:
            async with asyncio.timeout(timeout / 1000):
                await self.connection.send_frame(kind, request_id, encode_payload(body))
                phase = "rpc"
                result = await future
        except (TimeoutError, OSError) as exc:
            reason = _log_failure(self.connection, exc, phase)
            await self.close(reason)
            raise RpcError(reason) from exc
        except asyncio.CancelledError:
            await self.close("rpc_cancelled")
            raise
        finally:
            self.pending.pop(request_id, None)
            if future.done() and not future.cancelled():
                future.exception()
            else:
                future.cancel()
        if isinstance(result, RpcError):
            raise result
        return result

    async def _receive(self) -> None:
        reason = "peer_eof"
        try:
            while (frame := await self.connection.read_frame()) is not None:
                try:
                    self._deliver(frame)
                except ProtocolError as exc:
                    self.connection.received(frame, exc.code)
                    raise
                self.connection.received(frame, "ok")
        except asyncio.CancelledError:
            reason = "shutdown"
            raise
        except (ProtocolError, TimeoutError, OSError) as exc:
            reason = _log_failure(self.connection, exc, "read")
        finally:
            for entry in self.pending.values():
                if not entry.future.done():
                    entry.future.set_result(RpcError(reason))
            await self.connection.close(reason)

    def _deliver(self, frame: Frame) -> None:
        pending = self.pending.get(frame.header.request_id)
        if (
            pending is None
            or pending.future.done()
            or frame.header.type not in {pending.kind, ERROR}
        ):
            raise ProtocolError("BAD_FRAME", "unexpected RPC response")
        response = decode_frame_payload(frame)
        if frame.header.type == ERROR:
            pending.future.set_result(RemoteRpcError(response["code"]))
            return
        if "responder" in response:
            responder_id = response["responder"]["node_id"]
            if responder_id != self.expected_peer or self.connection.peer_id not in (
                None,
                responder_id,
            ):
                raise ProtocolError("BAD_PEER", "unexpected RPC peer")
        if any(
            response[field] != expected for field, expected in pending.expected.items()
        ):
            raise ProtocolError("BAD_FRAME", "unexpected RPC echo")
        pending.future.set_result(response)

    async def close(self, reason: str = "local_close") -> None:
        if not self.reader.done():
            self.reader.cancel()
        try:
            await self.connection.close(reason)
        finally:
            await asyncio.gather(self.reader, return_exceptions=True)
