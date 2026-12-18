"""Durable text and file receipt history."""

from contextlib import contextmanager, closing
from hashlib import sha256
from pathlib import Path
import sqlite3
import stat

from ..protocol.frame import ProtocolError
from ..protocol.schemas import validate_text


def check_storage_path(path: Path) -> None:
    if path.parent.resolve() != path.parent.absolute():
        raise ProtocolError("BAD_SCHEMA", "invalid storage directory")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ProtocolError("BAD_SCHEMA", "invalid stored file path")


def _connect(path: Path):
    for suffix in ("", "-journal", "-wal", "-shm"):
        check_storage_path(path.with_name(path.name + suffix))
    return sqlite3.connect(path)


class MessageHistory:
    def __init__(self, path: Path) -> None:
        self.db = _connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS incoming (
                sender_id BLOB NOT NULL,
                message_id BLOB NOT NULL,
                digest BLOB NOT NULL,
                text BLOB NOT NULL,
                PRIMARY KEY (sender_id, message_id)
            );
            CREATE TABLE IF NOT EXISTS outgoing (
                message_id BLOB PRIMARY KEY NOT NULL,
                destination_id BLOB NOT NULL,
                digest BLOB NOT NULL,
                text BLOB NOT NULL,
                status TEXT NOT NULL
            );
        """)

    @staticmethod
    def _content(peer_id: bytes, message_id: bytes, text: str) -> tuple[bytes, bytes]:
        if (
            type(peer_id) is not bytes
            or len(peer_id) != 32
            or type(message_id) is not bytes
            or len(message_id) != 16
        ):
            raise ProtocolError("BAD_SCHEMA", "invalid message identity")
        data = validate_text(text)
        return data, sha256(data).digest()

    def accept(self, sender_id: bytes, message_id: bytes, text: str) -> str:
        data, digest = self._content(sender_id, message_id, text)
        key = (sender_id, message_id)
        with self.db:
            inserted = self.db.execute(
                "INSERT INTO incoming VALUES (?, ?, ?, ?) ON CONFLICT(sender_id, message_id) DO NOTHING",
                (*key, digest, data),
            )
            if inserted.rowcount:
                return "delivered"
            stored = self.db.execute(
                "SELECT digest FROM incoming WHERE sender_id = ? AND message_id = ?",
                key,
            ).fetchone()
            if stored != (digest,):
                raise ProtocolError(
                    "CONFLICT", "message id already used for different content"
                )
            return "duplicate"

    def reserve(self, destination: bytes, message_id: bytes, text: str) -> None:
        data, digest = self._content(destination, message_id, text)
        with self.db:
            self.db.execute(
                "INSERT INTO outgoing VALUES (?, ?, ?, ?, 'pending') ON CONFLICT(message_id) DO NOTHING",
                (message_id, destination, digest, data),
            )
            previous = self.db.execute(
                "SELECT destination_id, digest FROM outgoing WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            if previous != (destination, digest):
                raise ProtocolError("CONFLICT", "outgoing message id already reserved")

    def confirm(self, message_id: bytes, status: str) -> None:
        with self.db:
            self.db.execute(
                "UPDATE outgoing SET status = ? WHERE message_id = ?",
                (status, message_id),
            )

    def snapshot(self) -> dict:
        return {
            "incoming": [
                {
                    "sender_id": sender.hex(),
                    "message_id": message.hex(),
                    "text": text.decode("utf-8"),
                }
                for sender, message, text in self.db.execute(
                    "SELECT sender_id, message_id, text FROM incoming ORDER BY rowid"
                )
            ],
            "outgoing": [
                {
                    "destination_id": dest.hex(),
                    "message_id": message.hex(),
                    "text": text.decode("utf-8"),
                    "status": status,
                }
                for dest, message, text, status in self.db.execute(
                    "SELECT destination_id, message_id, text, status FROM outgoing ORDER BY rowid"
                )
            ],
        }

    def close(self) -> None:
        self.db.close()


class FileHistory:
    def __init__(self, path: Path) -> None:
        self.path = path
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS incoming_files (
                    sender_id BLOB NOT NULL,
                    file_id BLOB NOT NULL,
                    name TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    digest BLOB NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('receiving', 'publishing', 'delivered')),
                    updated REAL NOT NULL,
                    PRIMARY KEY (sender_id, file_id)
                );
                CREATE TABLE IF NOT EXISTS incoming_file_blocks (
                    sender_id BLOB NOT NULL,
                    file_id BLOB NOT NULL,
                    block_index INTEGER NOT NULL,
                    digest BLOB NOT NULL,
                    PRIMARY KEY (sender_id, file_id, block_index),
                    FOREIGN KEY (sender_id, file_id) REFERENCES incoming_files ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS incoming_files_state_updated ON incoming_files(state, updated);
            """)

    @contextmanager
    def connect(self):
        with closing(_connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db
