"""TCP byte-stream adapter and reusable framed connection."""

import asyncio
from typing import Protocol
from uuid import uuid4

from ..config import TransportConfig
from ..metrics import Events
from ..protocol.frame import Frame, FrameDecoder, MessageType, encode_frame


class ByteStream(Protocol):
    async def read(self, size: int) -> bytes: ...
    def write(self, data: bytes) -> None: ...
    async def drain(self) -> None: ...
    async def close(self) -> None: ...


class TCPStream:
    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.reader = reader
        self.writer = writer
        self._closed = False
        writer.transport.set_write_buffer_limits(high=65_536)

    async def read(self, size: int) -> bytes:
        return await self.reader.read(size)

    def write(self, data: bytes) -> None:
        self.writer.write(data)

    async def drain(self) -> None:
        await self.writer.drain()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.writer.close()
        try:
            async with asyncio.timeout(1):
                await self.writer.wait_closed()
        except (OSError, TimeoutError):
            self.writer.transport.abort()
        except asyncio.CancelledError:
            self.writer.transport.abort()
            raise


class FramedConnection:
    def __init__(
        self,
        stream: ByteStream,
        config: TransportConfig,
        events: Events,
        side: str,
        allowed_types: frozenset[MessageType],
        *,
        peer_id: bytes | None = None,
        connection_id: str | None = None,
    ) -> None:
        self.stream = stream
        self.config = config
        self.events = events
        self.side = side
        self.id = connection_id or uuid4().hex
        self.peer_id = peer_id
        self.decoder = FrameDecoder(
            version=config.PROTOCOL_VERSION,
            max_payload=config.MAX_FRAME_PAYLOAD,
            allowed_types=allowed_types,
        )
        self.closed = False
        self._write_lock = asyncio.Lock()

    def log(self, event: str, **fields) -> None:
        self.events.emit(event, direction=self.side, connection_id=self.id, **fields)

    def received(self, frame: Frame, result: str) -> None:
        header = frame.header
        self.log(
            "frame_received",
            type=header.type.name,
            request_id=header.request_id.hex(),
            size=header.payload_length,
            result=result,
        )

    async def read_frame(self, *, timeout_s: float | None = None) -> Frame | None:
        async with asyncio.timeout(
            self.config.READ_TIMEOUT_MS / 1000 if timeout_s is None else timeout_s
        ):
            while True:
                # The decoder requests exactly the remaining header bytes first.
                data = await self.stream.read(min(self.decoder.bytes_needed, 16_384))
                if not data:
                    self.decoder.finish()
                    return None
                for frame in self.decoder.feed(data):
                    return frame

    async def send_frame(
        self, kind: MessageType, request_id: bytes, payload: bytes
    ) -> None:
        frame = encode_frame(
            kind,
            request_id,
            payload,
            version=self.config.PROTOCOL_VERSION,
            max_payload=self.config.MAX_FRAME_PAYLOAD,
        )
        async with asyncio.timeout(self.config.WRITE_TIMEOUT_MS / 1000):
            async with self._write_lock:
                self.stream.write(frame)
                await self.stream.drain()
        self.log(
            "frame_sent",
            type=kind.name,
            request_id=request_id.hex(),
            size=len(payload),
            result="ok",
        )

    async def close(self, reason: str) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            await self.stream.close()
        finally:
            self.log("connection_closed", reason=reason)
