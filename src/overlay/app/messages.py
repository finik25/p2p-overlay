"""End-to-end text sessions over confirmed tunnel byte streams."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import closing
from pathlib import Path
from secrets import token_bytes
import sqlite3
from time import monotonic

from ..metrics import Events
from ..protocol.codec import encode_payload
from ..protocol.frame import MessageType, ProtocolError
from ..protocol.rpc import RemoteRpcError, decode_frame_payload
from ..protocol.schemas import (
    APP_ACK,
    APP_MESSAGE,
    ERROR,
    FILE_ACK,
    FILE_BEGIN,
    FILE_BLOCK,
    FILE_PHASES,
    SESSION_OK,
    SESSION_OPEN,
    validate_payload,
)
from ..transport.stream import FramedConnection
from ..tunnel.endpoint import MessageEndpoint
from .history import MessageHistory
from .files import Files, file_requests, source_metadata


async def _write(
    connection: FramedConnection, kind: MessageType, request_id: bytes, body: dict
) -> None:
    validate_payload(kind, body)
    await connection.send_frame(kind, request_id, encode_payload(body))


async def _read(connection: FramedConnection):
    frame = await connection.read_frame()
    if frame is None:
        raise ConnectionError("E2E stream ended")
    body = decode_frame_payload(frame)
    connection.received(frame, "ok")
    return frame.header, body


async def _exchange(
    connection: FramedConnection, kind: MessageType, body: dict, expected: MessageType
) -> dict:
    request_id = token_bytes(16)
    connection.decoder.allowed_types = frozenset({expected, ERROR})
    await _write(connection, kind, request_id, body)
    header, reply = await _read(connection)
    if header.request_id != request_id or header.type not in (expected, ERROR):
        raise ProtocolError("BAD_FRAME", "unexpected E2E response")
    if header.type == ERROR:
        raise RemoteRpcError(reply["code"])
    return reply


class Messages:
    def __init__(
        self,
        build: Callable[[bytes], Awaitable[MessageEndpoint]],
        history: MessageHistory,
        events: Events,
        files: Files | None = None,
    ) -> None:
        self._build = build
        self.history = history
        self.events = events
        self.files = files
        self._file_maintenance = None
        self._sending = asyncio.Lock()
        self._receivers: set[asyncio.Task] = set()
        self._closed = False
        self.before_ack: Callable[[MessageEndpoint], Awaitable[None]] | None = None
        self.drop_file_ack: str | None = None

    async def start(self) -> None:
        if self.files is not None:
            await self.files.run(self.files.recover)
            self._file_maintenance = asyncio.create_task(self.files.maintain())

    def listen(self, circuit: MessageEndpoint) -> None:
        task = asyncio.create_task(self._receive(circuit))
        self._receivers.add(task)
        task.add_done_callback(self._receivers.discard)

    async def close(self) -> None:
        self._closed = True
        receivers = tuple(self._receivers)
        tasks = (
            (*receivers, self._file_maintenance)
            if self._file_maintenance
            else receivers
        )
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        async with self._sending:
            self.history.close()

    @staticmethod
    def _binding(circuit: MessageEndpoint, session_id: bytes) -> dict:
        return {
            "session_id": session_id,
            "tunnel_id": circuit.tunnel_id,
            "source_id": circuit.source_id,
            "destination_id": circuit.destination_id,
        }

    async def _open_session(self, connection, circuit, destination: bytes) -> bytes:
        if circuit.destination_id != destination:
            raise ProtocolError("BAD_PEER", "tunnel destination differs from recipient")
        session_id = token_bytes(16)
        opening = self._binding(circuit, session_id)
        if await _exchange(connection, SESSION_OPEN, opening, SESSION_OK) != opening:
            raise ProtocolError("BAD_PEER", "invalid E2E session confirmation")
        return session_id

    async def _receive(self, circuit: MessageEndpoint) -> None:
        connection = None
        try:
            connection = await circuit.open()
            header, opening = await _read(connection)
            if header.type != SESSION_OPEN or opening != self._binding(
                circuit, opening.get("session_id")
            ):
                raise ProtocolError("BAD_PEER", "invalid E2E session binding")
            session_id = opening["session_id"]
            await _write(connection, SESSION_OK, header.request_id, opening)
            await self._receive_messages(connection, circuit, session_id)
        except (OSError, ProtocolError, sqlite3.Error) as exc:
            self.events.tunnel(
                "e2e_closed",
                circuit.tunnel_id,
                reason=exc.code
                if isinstance(exc, ProtocolError)
                else type(exc).__name__,
            )
        finally:
            if connection is not None:
                await connection.close("e2e_closed")
            else:
                await circuit.close()

    async def _receive_messages(
        self, connection: FramedConnection, circuit: MessageEndpoint, session_id: bytes
    ) -> None:
        connection.decoder.allowed_types = frozenset({APP_MESSAGE, *FILE_PHASES})
        while (frame := await connection.read_frame()) is not None:
            kind = frame.header.type
            body = decode_frame_payload(frame)
            if body["session_id"] != session_id:
                raise ProtocolError("BAD_PEER", "request outside its E2E session")
            connection.received(frame, "ok")
            try:
                if kind in FILE_PHASES:
                    if self.files is None:
                        raise ProtocolError("BAD_SCHEMA", "file service disabled")
                    reply = await self.files.run(
                        self.files.accept, connection.peer_id, kind, body
                    )
                    if self.drop_file_ack == reply["phase"]:
                        self.drop_file_ack = None
                        connection.log(
                            "file_ack_dropped",
                            phase=reply["phase"],
                            file_id=reply["file_id"].hex(),
                        )
                        await circuit.close()
                        return
                    reply_kind = FILE_ACK
                else:
                    message_id = body["message_id"]
                    status = self.history.accept(
                        connection.peer_id, message_id, body["text"]
                    )
                    self.events.tunnel(
                        "message_received",
                        circuit.tunnel_id,
                        message_id=message_id.hex(),
                        status=status,
                    )
                    if self.before_ack is not None:
                        await self.before_ack(circuit)
                    reply_kind = APP_ACK
                    reply = {
                        "message_id": message_id,
                        "session_id": session_id,
                        "status": status,
                    }
            except ProtocolError as exc:
                if kind in FILE_PHASES:
                    self.events.file_transfer(
                        "file_rejected",
                        connection.peer_id,
                        body["file_id"],
                        phase=FILE_PHASES[kind],
                        reason=exc.code,
                    )
                else:
                    self.events.tunnel(
                        "message_rejected",
                        circuit.tunnel_id,
                        message_id=body["message_id"].hex(),
                        reason=exc.code,
                    )
                await _write(
                    connection,
                    ERROR,
                    frame.header.request_id,
                    {"code": exc.code, "message": "request rejected"},
                )
                return
            await _write(connection, reply_kind, frame.header.request_id, reply)

    async def _send_one(
        self, connection, circuit, session_id, message_id, text, attempt
    ):
        ack = await _exchange(
            connection,
            APP_MESSAGE,
            {
                "message_id": message_id,
                "session_id": session_id,
                "text": text,
            },
            APP_ACK,
        )
        if ack["message_id"] != message_id or ack["session_id"] != session_id:
            raise ProtocolError("BAD_FRAME", "invalid E2E message acknowledgement")
        self.history.confirm(message_id, ack["status"])
        self.events.tunnel(
            "message_ack",
            circuit.tunnel_id,
            message_id=message_id.hex(),
            session_id=session_id.hex(),
            status=ack["status"],
            attempt=attempt,
        )
        return {
            "message_id": message_id.hex(),
            "session_id": session_id.hex(),
            "tunnel_id": circuit.tunnel_id.hex(),
            "status": ack["status"],
            "attempt": attempt,
        }

    async def measure_session(
        self, destination: bytes, text: str, count: int
    ) -> list[dict]:
        if type(count) is not int or not 1 <= count <= 100:
            raise ValueError("invalid session sample count")
        async with asyncio.timeout(60), self._sending:
            if self._closed:
                raise ConnectionError("message service closed")
            started = monotonic()
            circuit = await self._build(destination)
            built = monotonic()
            connection = None
            samples = []
            try:
                connection = await circuit.open()
                session_id = await self._open_session(connection, circuit, destination)
                for index in range(count):
                    message_id = token_bytes(16)
                    phase = "first" if index == 0 else "established"
                    start = monotonic()
                    status = "failed"
                    try:
                        self.history.reserve(destination, message_id, text)
                        await self._send_one(
                            connection, circuit, session_id, message_id, text, 1
                        )
                        status = "passed"
                    finally:
                        sample = dict(
                            message_id=message_id.hex(),
                            session_id=session_id.hex(),
                            phase=phase,
                            status=status,
                            elapsed_ms=(monotonic() - start) * 1000,
                        )
                        if index == 0:
                            sample.update(
                                build_ms=(built - started) * 1000,
                                first_ack_ms=(monotonic() - started) * 1000,
                            )
                        self.events.tunnel(
                            "session_sample", circuit.tunnel_id, **sample
                        )
                        samples.append(sample)
                return samples
            finally:
                if connection is None:
                    await circuit.close()
                else:
                    await connection.close("e2e_closed")

    async def send(
        self,
        destination: bytes,
        text: str,
        *,
        message_id: bytes | None = None,
        circuit: MessageEndpoint | None = None,
    ) -> dict:
        message_id = token_bytes(16) if message_id is None else message_id
        async with asyncio.timeout(60), self._sending:
            if self._closed:
                raise ConnectionError("message service closed")
            self.history.reserve(destination, message_id, text)
            circuit = circuit or await self._build(destination)
            for attempt in range(1, 4):
                connection = None
                retry = False
                try:
                    if circuit.destination_id != destination:
                        raise ProtocolError(
                            "BAD_PEER", "tunnel destination differs from recipient"
                        )
                    connection = await circuit.open()
                    session_id = await self._open_session(
                        connection, circuit, destination
                    )
                    return await self._send_one(
                        connection, circuit, session_id, message_id, text, attempt
                    )
                except OSError:
                    retry = attempt < 3
                    if retry:
                        circuit.fail()
                        self.events.tunnel(
                            "message_retry",
                            circuit.tunnel_id,
                            message_id=message_id.hex(),
                            attempt=attempt,
                        )
                finally:
                    if connection is not None:
                        await connection.close("e2e_closed")
                    elif not retry:
                        await circuit.close()
                if not retry:
                    break
                circuit = await circuit.recover()
        raise ConnectionError("message delivery unknown")

    async def send_file(
        self, destination: bytes, path: Path, *, file_id: bytes | None = None
    ) -> dict:
        if self.files is None:
            raise ProtocolError("BAD_SCHEMA", "file service disabled")
        file_id = token_bytes(16) if file_id is None else file_id
        metadata = await asyncio.to_thread(
            source_metadata, path, self.files.config.max_file_bytes
        )
        validate_payload(
            FILE_BEGIN, {**metadata, "file_id": file_id, "session_id": bytes(16)}
        )
        async with self._sending:
            if self._closed:
                raise ConnectionError("message service closed")
            return await self._transfer(destination, path, file_id, metadata)

    async def _transfer(self, destination, path, file_id, metadata) -> dict:
        started = monotonic()
        retries = dict.fromkeys(FILE_PHASES.values(), 0)
        unique_blocks = duplicate_acks = 0
        circuit = await self._build(destination)
        connection = None
        try:
            with closing(file_requests(path, metadata)) as requests:
                for kind, body in requests:
                    phase = FILE_PHASES[kind]
                    for attempt in range(3):
                        try:
                            if connection is None:
                                connection = await circuit.open()
                                session_id = await self._open_session(
                                    connection, circuit, destination
                                )
                            expected = {
                                "session_id": session_id,
                                "file_id": file_id,
                                "phase": phase,
                            }
                            if kind == FILE_BLOCK:
                                expected["index"] = body["index"]
                            ack = await _exchange(
                                connection,
                                kind,
                                {
                                    **body,
                                    "session_id": session_id,
                                    "file_id": file_id,
                                },
                                FILE_ACK,
                            )
                            if any(
                                ack[key] != value for key, value in expected.items()
                            ):
                                raise ProtocolError(
                                    "BAD_FRAME", "unexpected file acknowledgement"
                                )
                        except OSError:
                            if attempt == 2:
                                raise
                            retries[phase] += 1
                            circuit.fail()
                            if connection is not None:
                                await connection.close("file_retry")
                                connection = None
                            circuit = await circuit.recover()
                        else:
                            duplicate_acks += ack["status"] == "duplicate"
                            unique_blocks += kind == FILE_BLOCK
                            break
            elapsed = monotonic() - started
            result = {
                "file_id": file_id.hex(),
                "tunnel_id": circuit.tunnel_id.hex(),
                "sha256": metadata["sha256"].hex(),
                "size": metadata["size"],
                "unique_blocks": unique_blocks,
                "retries": retries,
                "duplicate_acks": duplicate_acks,
                "elapsed_s": elapsed,
                "goodput_bytes_s": metadata["size"] / elapsed,
            }
            connection.log("file_sent", **result)
            return result
        finally:
            if connection is not None:
                await connection.close("file_complete")
            else:
                await circuit.close()
