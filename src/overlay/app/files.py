"""Durable file reception and bounded streaming of a local source file."""

import asyncio
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import stat
from threading import Lock
from time import time

from ..config import AppConfig
from ..metrics import Events
from ..protocol.frame import FILE_CHUNK_BYTES, ProtocolError
from ..protocol.schemas import (
    FILE_BEGIN,
    FILE_BLOCK,
    FILE_END,
    FILE_PHASES,
    file_chunk_count,
    validate_file_name,
    validate_payload,
)
from .history import FileHistory, check_storage_path


_KEY = "sender_id = ? AND file_id = ?"


def _digest(stream, size: int) -> bytes:
    digest = sha256()
    remaining = size
    while remaining:
        data = stream.read(min(remaining, FILE_CHUNK_BYTES))
        if not data:
            raise ProtocolError("BAD_HASH", "unexpected file length")
        digest.update(data)
        remaining -= len(data)
    if stream.read(1):
        raise ProtocolError("BAD_HASH", "unexpected file length")
    return digest.digest()


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Files:
    def __init__(
        self, state_dir: Path, config: AppConfig, events: Events, *, clock=time
    ) -> None:
        self.config = config
        self.events = events
        self.clock = clock
        self._lock = Lock()
        state_dir = state_dir.resolve()
        self.inbox = state_dir / "inbox"
        self.temp = state_dir / "tmp"
        for directory in (self.inbox, self.temp):
            directory.mkdir(exist_ok=True)
            if directory.resolve() != directory:
                raise ValueError("file directory must be inside node state")
        if self.inbox.stat().st_dev != self.temp.stat().st_dev:
            raise ValueError("inbox and tmp must share a volume")
        self.history = FileHistory(state_dir / "app.sqlite")

    def _paths(self, key: tuple[bytes, bytes]) -> tuple[Path, Path]:
        stem = "-".join(item.hex() for item in key)
        paths = self.temp / (stem + ".part"), self.inbox / stem
        for path in paths:
            check_storage_path(path)
        return paths

    async def run(self, action, *args):
        # A cancelled session must let an in-flight write finish before shutdown
        # closes the event log. Other requests can safely repeat the operation.
        task = asyncio.create_task(asyncio.to_thread(action, *args))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.gather(task, return_exceptions=True)
            raise

    async def maintain(self) -> None:
        while True:
            await asyncio.sleep(min(5, self.config.incomplete_timeout_s))
            try:
                await self.run(self.cleanup)
            except (OSError, sqlite3.Error) as exc:
                self.events.emit("file_cleanup_failed", reason=type(exc).__name__)

    def recover(self) -> None:
        with self._lock, self.history.connect() as db:
            for row in db.execute(
                "SELECT * FROM incoming_files WHERE state = 'publishing'"
            ).fetchall():
                key = row["sender_id"], row["file_id"]
                try:
                    self._publish(db, key, row)
                except ProtocolError as exc:
                    self.events.file_transfer(
                        "file_recovery_failed", *key, reason=exc.code
                    )
                else:
                    self.events.file_transfer("file_recovered", *key)
            self._cleanup(db, self.clock())
            # A crash can leave a newly created part without a committed BEGIN.
            if self.temp.resolve() != self.temp:
                raise ProtocolError("BAD_SCHEMA", "invalid storage directory")
            for path in self.temp.glob("*.part"):
                match = re.fullmatch(r"([0-9a-f]{64})-([0-9a-f]{32})\.part", path.name)
                if match:
                    key = tuple(bytes.fromhex(value) for value in match.groups())
                    if not db.execute(
                        "SELECT 1 FROM incoming_files WHERE " + _KEY, key
                    ).fetchone():
                        path.unlink()

    def cleanup(self) -> None:
        with self._lock, self.history.connect() as db:
            self._cleanup(db, self.clock())

    def _cleanup(self, db, now: float) -> None:
        for row in db.execute(
            "SELECT * FROM incoming_files WHERE state != 'delivered' AND updated <= ?",
            (now - self.config.incomplete_timeout_s,),
        ).fetchall():
            key = row["sender_id"], row["file_id"]
            if row["state"] == "publishing":
                try:
                    self._publish(db, key, row)
                except ProtocolError as exc:
                    if exc.code != "BAD_HASH":
                        raise
                    self.events.file_transfer(
                        "file_recovery_failed", *key, reason=exc.code
                    )
                else:
                    continue
            temporary, _ = self._paths(key)
            temporary.unlink(missing_ok=True)
            _sync_directory(self.temp)
            with db:
                db.execute("DELETE FROM incoming_files WHERE " + _KEY, key)
            self.events.file_transfer("file_expired", *key)

    def accept(self, sender: bytes, kind, body: dict) -> dict:
        validate_payload(kind, body)
        if type(sender) is not bytes or len(sender) != 32:
            raise ProtocolError("BAD_PEER", "missing authenticated sender")
        key = sender, body["file_id"]
        phase = FILE_PHASES[kind]
        with self._lock, self.history.connect() as db:
            now = self.clock()
            self._cleanup(db, now)
            row = db.execute(
                "SELECT * FROM incoming_files WHERE " + _KEY, key
            ).fetchone()
            if kind == FILE_BEGIN:
                status = self._begin(db, key, row, body, now)
            elif row is None:
                raise ProtocolError("UNKNOWN_FILE", "file reservation not found")
            elif kind == FILE_BLOCK:
                status = self._block(db, key, row, body, now)
            else:
                status = self._end(db, key, row)
        ack = {
            "session_id": body["session_id"],
            "file_id": key[1],
            "phase": phase,
            "status": status,
        }
        if kind == FILE_BLOCK:
            ack["index"] = body["index"]
        self.events.file_transfer(
            "file_accepted",
            *key,
            phase=phase,
            status=status,
            **(
                {"index": ack["index"], "size": len(body["data"])}
                if kind == FILE_BLOCK
                else {}
            ),
        )
        return ack

    def _begin(self, db, key, row, body, now: float) -> str:
        metadata = body["name"], body["size"], body["chunk_count"], body["sha256"]
        if row is not None:
            if metadata != (
                row["name"],
                row["size"],
                row["chunk_count"],
                row["digest"],
            ):
                raise ProtocolError("CONFLICT", "file metadata changed")
            if row["state"] == "receiving":
                with db:
                    db.execute(
                        "UPDATE incoming_files SET updated = ? WHERE " + _KEY,
                        (now, *key),
                    )
            return "duplicate"
        active, reserved = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM incoming_files WHERE state != 'delivered'"
        ).fetchone()
        if (
            active >= self.config.max_active_files
            or body["size"] > self.config.max_file_bytes
            or reserved + body["size"] > self.config.temp_quota_bytes
        ):
            raise ProtocolError(
                "LIMIT", "file size or temporary transfer quota exceeded"
            )
        temporary, _ = self._paths(key)
        # A previous process may have stopped between creating this file and
        # committing its reservation. An untracked path never contains blocks.
        temporary.unlink(missing_ok=True)
        with temporary.open("xb") as stream:
            os.fsync(stream.fileno())
        _sync_directory(self.temp)
        try:
            with db:
                db.execute(
                    "INSERT INTO incoming_files VALUES (?, ?, ?, ?, ?, ?, 'receiving', ?)",
                    (*key, *metadata, now),
                )
        except sqlite3.Error:
            temporary.unlink()
            raise
        return "ok"

    def _block(self, db, key, row, body, now: float) -> str:
        index, data = body["index"], body["data"]
        offset = index * FILE_CHUNK_BYTES
        if index >= row["chunk_count"] or len(data) != min(
            FILE_CHUNK_BYTES, row["size"] - offset
        ):
            raise ProtocolError("BAD_SCHEMA", "invalid block index or length")
        digest = sha256(data).digest()
        if digest != body["block_sha256"]:
            raise ProtocolError("BAD_HASH", "block digest mismatch")
        stored = db.execute(
            "SELECT digest FROM incoming_file_blocks WHERE "
            + _KEY
            + " AND block_index = ?",
            (*key, index),
        ).fetchone()
        if stored is not None and stored["digest"] != digest:
            raise ProtocolError("CONFLICT", "block digest changed")
        if row["state"] != "receiving":
            if stored is None:
                raise ProtocolError("CONFLICT", "file already finalized")
            return "duplicate"
        if stored is None:
            temporary, _ = self._paths(key)
            with temporary.open("r+b") as stream:
                stream.seek(offset)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        with db:
            if stored is None:
                db.execute(
                    "INSERT INTO incoming_file_blocks VALUES (?, ?, ?, ?)",
                    (*key, index, digest),
                )
            db.execute(
                "UPDATE incoming_files SET updated = ? WHERE " + _KEY, (now, *key)
            )
        return "ok" if stored is None else "duplicate"

    def _end(self, db, key, row) -> str:
        if row["state"] == "delivered":
            return "duplicate"
        if row["state"] == "publishing":
            self._publish(db, key, row)
            return "duplicate"
        (blocks,) = db.execute(
            "SELECT COUNT(*) FROM incoming_file_blocks WHERE " + _KEY, key
        ).fetchone()
        if blocks != row["chunk_count"]:
            raise ProtocolError("BAD_SCHEMA", "missing file blocks")
        temporary, destination = self._paths(key)
        if destination.exists():
            raise ProtocolError("CONFLICT", "file destination already exists")
        self._verify(temporary, row)
        with db:
            db.execute(
                "UPDATE incoming_files SET state = 'publishing' WHERE " + _KEY, key
            )
        self._install(db, key, temporary, destination)
        return "ok"

    @staticmethod
    def _verify(path: Path, row) -> None:
        try:
            with path.open("rb") as stream:
                if _digest(stream, row["size"]) != row["digest"]:
                    raise ProtocolError("BAD_HASH", "file digest mismatch")
        except FileNotFoundError as exc:
            raise ProtocolError("BAD_HASH", "reserved file missing") from exc

    def _publish(self, db, key, row) -> None:
        temporary, destination = self._paths(key)
        if destination.exists():
            self._verify(destination, row)
            temporary.unlink(missing_ok=True)
        else:
            self._verify(temporary, row)
        self._install(db, key, temporary, destination)

    def _install(self, db, key, temporary: Path, destination: Path) -> None:
        if not destination.exists():
            os.replace(temporary, destination)
        _sync_directory(self.inbox)
        _sync_directory(self.temp)
        with db:
            db.execute(
                "UPDATE incoming_files SET state = 'delivered' WHERE " + _KEY, key
            )


def source_metadata(path: Path, max_bytes: int) -> dict:
    validate_file_name(path.name)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ProtocolError("BAD_SCHEMA", "source must be a regular file")
    if info.st_size > max_bytes:
        raise ProtocolError("LIMIT", "source file too large")
    with path.open("rb") as stream:
        digest = _digest(stream, info.st_size)
    return {
        "name": path.name,
        "size": info.st_size,
        "chunk_bytes": FILE_CHUNK_BYTES,
        "chunk_count": file_chunk_count(info.st_size),
        "sha256": digest,
    }


def file_requests(path: Path, metadata: dict):
    yield FILE_BEGIN, metadata
    remaining = metadata["size"]
    with path.open("rb") as stream:
        for index in range(metadata["chunk_count"]):
            size = min(FILE_CHUNK_BYTES, remaining)
            data = stream.read(size)
            if len(data) != size:
                raise ProtocolError("BAD_HASH", "source file changed during transfer")
            yield (
                FILE_BLOCK,
                {"index": index, "data": data, "block_sha256": sha256(data).digest()},
            )
            remaining -= size
        if stream.read(1):
            raise ProtocolError("BAD_HASH", "source file grew during transfer")
    yield FILE_END, {}
