"""Duplex tunnel links and bounded endpoint byte streams."""

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from secrets import token_bytes

from ..protocol.codec import encode_payload
from ..protocol.frame import MAX_TUNNEL_CHUNK, Frame, MessageType, ProtocolError
from ..protocol.rpc import decode_frame_payload
from ..protocol.schemas import (
    ACK,
    BUILD,
    BUILD_FAIL,
    BUILD_OK,
    CLOSE,
    DATA,
    PROBE,
    PROBE_OK,
    TUNNEL_TYPES,
    validate_payload,
)
from ..transport.stream import FramedConnection


_REPLIES = {BUILD: {BUILD_OK, BUILD_FAIL}, DATA: {ACK}, PROBE: {PROBE_OK}}
_RESPONSES = {BUILD_OK, BUILD_FAIL, ACK, PROBE_OK}
Reply = tuple[MessageType, dict]


@dataclass(slots=True)
class _Pending:
    kind: MessageType
    body: dict
    result: asyncio.Future


class HopLink:
    """One authenticated connection bound to one circuit and neighbor."""

    def __init__(
        self,
        connection: FramedConnection,
        timeout_s: float,
        idle_s: float,
        handle: Callable[["HopLink", MessageType, dict], Awaitable[Reply | None]],
        lost: Callable[["HopLink"], None],
    ) -> None:
        self.connection = connection
        self.peer_id = connection.peer_id
        self.timeout_s = timeout_s
        self.idle_s = idle_s
        self.handle = handle
        self.lost = lost
        self.build_sent = asyncio.Event()
        self.build_replied = False
        self.closed = False
        self.task: asyncio.Task | None = None
        self._handlers: dict[MessageType, asyncio.Task] = {}
        self._replying: set[MessageType] = set()
        self._deferred: dict[MessageType, tuple[bytes, dict]] = {}
        self._pending: dict[bytes, _Pending] = {}
        self._expired_probes: deque[tuple[bytes, bytes]] = deque(maxlen=16)

    def start(self, first: Frame | None = None) -> None:
        self.connection.decoder.allowed_types = TUNNEL_TYPES
        self.task = asyncio.create_task(self._run(first))

    async def request(
        self, kind: MessageType, body: dict, *, timeout_s: float | None = None
    ) -> Reply:
        if self.closed or len(self._pending) >= 3:
            raise ConnectionError("tunnel link unavailable")
        request_id = token_bytes(16)
        while request_id in self._pending:
            request_id = token_bytes(16)
        result = asyncio.get_running_loop().create_future()
        self._pending[request_id] = _Pending(kind, body, result)
        try:
            async with asyncio.timeout(
                self.timeout_s if timeout_s is None else timeout_s
            ):
                await self._send(kind, request_id, body)
                reply = await result
            if reply is None:
                raise ConnectionError("tunnel link lost")
            return reply
        except TimeoutError:
            if kind == PROBE:
                self._expired_probes.append((request_id, body["tunnel_id"]))
            raise
        finally:
            self._pending.pop(request_id, None)

    async def notify_close(self, tunnel_id: bytes, reason: str) -> None:
        if not self.closed:
            async with asyncio.timeout(min(self.timeout_s, 1)):
                await self._send(
                    CLOSE, token_bytes(16), {"tunnel_id": tunnel_id, "reason": reason}
                )

    async def _send(self, kind: MessageType, request_id: bytes, body: dict) -> None:
        validate_payload(kind, body)
        await self.connection.send_frame(kind, request_id, encode_payload(body))

    async def _run(self, frame: Frame | None) -> None:
        try:
            if frame is None:
                frame = await self.connection.read_frame(timeout_s=self.idle_s)
            while frame is not None:
                kind, request_id = frame.header.type, frame.header.request_id
                body = decode_frame_payload(frame)
                if kind in _RESPONSES:
                    self._deliver(kind, request_id, body)
                elif kind == CLOSE:
                    await self.handle(self, kind, body)
                else:
                    if kind in self._handlers and not self._handlers[kind].done():
                        # The peer can receive our ACK before local drain() returns.
                        # Keep the reader available for replies in the reverse direction.
                        if kind not in self._replying or kind in self._deferred:
                            raise ProtocolError(
                                "BAD_FRAME", "overlapping tunnel request"
                            )
                        self._deferred[kind] = (request_id, body)
                    else:
                        self._handlers[kind] = asyncio.create_task(
                            self._respond(kind, request_id, body)
                        )
                self.connection.received(frame, "ok")
                frame = await self.connection.read_frame(timeout_s=self.idle_s)
        except (OSError, ProtocolError) as exc:
            self.connection.log(
                "tunnel_link_error",
                reason=str(exc) if isinstance(exc, ProtocolError) else "io_or_timeout",
            )
        finally:
            self.closed = True
            for pending in self._pending.values():
                if not pending.result.done():
                    pending.result.set_result(None)
            handlers = tuple(self._handlers.values())
            for task in handlers:
                task.cancel()
            await asyncio.gather(*handlers, return_exceptions=True)
            self._handlers.clear()
            self._deferred.clear()
            self.lost(self)
            await self.connection.close("tunnel_link_closed")

    def _deliver(self, kind: MessageType, request_id: bytes, body: dict) -> None:
        pending = self._pending.get(request_id)
        if (
            pending is None
            and kind == PROBE_OK
            and (request_id, body["tunnel_id"]) in self._expired_probes
        ):
            self.connection.log("tunnel_probe_late", request_id=request_id.hex())
            return
        if (
            pending is None
            or pending.result.done()
            or kind not in _REPLIES[pending.kind]
            or body["tunnel_id"] != pending.body["tunnel_id"]
        ):
            raise ProtocolError("BAD_FRAME", "unexpected tunnel reply")
        if kind == ACK and body["next_offset"] != pending.body["offset"] + len(
            pending.body["data"]
        ):
            raise ProtocolError("BAD_FRAME", "invalid tunnel acknowledgement offset")
        if kind == BUILD_OK:
            self.build_replied = True
        pending.result.set_result((kind, body))

    async def _respond(self, kind: MessageType, request_id: bytes, body: dict) -> None:
        try:
            while True:
                reply = await self.handle(self, kind, body)
                if reply is None:
                    return
                if kind in (DATA, PROBE):
                    self._replying.add(kind)
                await self._send(reply[0], request_id, reply[1])
                self._replying.discard(kind)
                if reply[0] == BUILD_OK:
                    self.build_sent.set()
                if reply[0] == BUILD_FAIL:
                    self.lost(self)
                    if self.task is not None:
                        self.task.cancel()
                next_request = self._deferred.pop(kind, None)
                if next_request is None:
                    return
                request_id, body = next_request
        except (OSError, ProtocolError) as exc:
            self.connection.log(
                "tunnel_frame_rejected",
                reason=str(exc) if isinstance(exc, ProtocolError) else "io_or_timeout",
            )
            self.lost(self)
            if self.task is not None and not self.closed:
                self.task.cancel()
        finally:
            self._replying.discard(kind)

    async def close(self) -> None:
        if self.task is not None:
            if not self.closed:
                self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
        # A task cancelled before its first turn never executes its finally block.
        self.closed = True
        for pending in self._pending.values():
            if not pending.result.done():
                pending.result.set_result(None)
        await self.connection.close("tunnel_link_closed")


class FragmentQueue:
    def __init__(self) -> None:
        self._queue: asyncio.Queue[tuple[int, bytes] | None] = asyncio.Queue(4)
        self.closed = False

    async def put(self, offset: int, data: bytes) -> None:
        if self.closed:
            raise ConnectionError("tunnel input closed")
        await self._queue.put((offset, data))
        if self.closed:
            self.close()
            raise ConnectionError("tunnel input closed")

    async def get(self) -> tuple[int, bytes] | None:
        if self.closed:
            return None
        item = await self._queue.get()
        if item is None:
            # Wake the next reader that was already waiting when close ran.
            self._queue.put_nowait(None)
        return item

    def close(self) -> None:
        self.closed = True
        while not self._queue.empty():
            self._queue.get_nowait()
        self._queue.put_nowait(None)


class TunnelStream:
    """Endpoint ByteStream. A replacement circuit starts with a fresh stream."""

    def __init__(
        self,
        inbox: FragmentQueue,
        transmit: Callable[[int, bytes], Awaitable[None]],
        close: Callable[[], None],
        *,
        failed: Callable[[], None] | None = None,
    ) -> None:
        self._inbox = inbox
        self._transmit = transmit
        self._close = close
        self._on_failure = failed or close
        self._pending = bytearray()
        self._read_buffer = b""
        self._sent = 0
        self._failed = False
        self._write_lock = asyncio.Lock()

    async def read(self, size: int) -> bytes:
        if self._failed:
            raise ConnectionError("tunnel stream failed")
        if size <= 0 or self._inbox.closed:
            return b""
        if not self._read_buffer:
            fragment = await self._inbox.get()
            if self._failed:
                raise ConnectionError("tunnel stream failed")
            if fragment is None:
                return b""
            _, self._read_buffer = fragment
        result, self._read_buffer = self._read_buffer[:size], self._read_buffer[size:]
        return result

    def write(self, data: bytes) -> None:
        if self._failed or self._inbox.closed:
            raise ConnectionError("tunnel stream closed")
        if len(self._pending) + len(data) > 8 * MAX_TUNNEL_CHUNK:
            raise BufferError("tunnel output queue limit")
        self._pending.extend(data)

    async def drain(self) -> None:
        async with self._write_lock:
            if self._failed or self._inbox.closed:
                raise ConnectionError("tunnel stream closed")
            while self._pending:
                chunk = bytes(self._pending[:MAX_TUNNEL_CHUNK])
                try:
                    await self._transmit(self._sent, chunk)
                except (OSError, asyncio.CancelledError):
                    self.discard(failed=True)
                    self._on_failure()
                    raise
                self._sent += len(chunk)
                del self._pending[: len(chunk)]

    def discard(self, *, failed: bool = False) -> None:
        self._failed |= failed
        self._read_buffer = b""
        self._pending.clear()

    async def close(self) -> None:
        self._close()
