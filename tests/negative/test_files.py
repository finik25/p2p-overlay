from hashlib import sha256
import os

import pytest

from overlay.app.files import Files
from overlay.config import AppConfig
from overlay.metrics import Events
from overlay.protocol.frame import FILE_CHUNK_BYTES as CHUNK, ProtocolError
from overlay.protocol.schemas import (
    FILE_BEGIN,
    FILE_BLOCK,
    FILE_END,
    file_chunk_count,
    validate_file_name,
)


SENDER = bytes(32)
IDENTITY = {"file_id": bytes(16), "session_id": bytes(16)}


@pytest.fixture
def store(tmp_path):
    events = Events(tmp_path / "events.jsonl", SENDER, "INFO")
    now = [1000.0]
    files = Files(
        tmp_path,
        AppConfig(
            temp_quota_bytes=CHUNK + 1, max_active_files=1, incomplete_timeout_s=2
        ),
        events,
        clock=lambda: now[0],
    )
    try:
        yield files, now
    finally:
        events.close()


def begin(data, **overrides):
    return (
        IDENTITY
        | {
            "name": "a.bin",
            "size": len(data),
            "chunk_bytes": CHUNK,
            "chunk_count": file_chunk_count(len(data)),
            "sha256": sha256(data).digest(),
        }
        | overrides
    )


def block(data, **overrides):
    return (
        IDENTITY
        | {"index": 0, "data": data, "block_sha256": sha256(data).digest()}
        | overrides
    )


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../x",
        "a/b",
        r"a\b",
        "C:x",
        ".a",
        "a.",
        "CON",
        "con.txt",
        "PrN.bin",
        "AUX",
        "nul.tar.gz",
        "COM9.log",
        "lpt1",
        "é.txt",
        "a" * 97,
    ],
)
def test_reject_unsafe_names(name):
    with pytest.raises(ProtocolError):
        validate_file_name(name)


def test_reject_bad_blocks_conflicts_and_missing_blocks(store):
    files, _ = store
    data = b"x" * (CHUNK + 1)
    files.accept(SENDER, FILE_BEGIN, begin(data))
    for message, code in (
        (block(b"x" * CHUNK, block_sha256=bytes(32)), "BAD_HASH"),
        (block(b"x", index=2), "BAD_SCHEMA"),
        (block(b"xx", index=1), "BAD_SCHEMA"),
    ):
        with pytest.raises(ProtocolError) as error:
            files.accept(SENDER, FILE_BLOCK, message)
        assert error.value.code == code
    assert next(files.temp.iterdir()).stat().st_size == 0
    files.accept(SENDER, FILE_BLOCK, block(data[:CHUNK]))
    with pytest.raises(ProtocolError, match="block digest changed"):
        files.accept(SENDER, FILE_BLOCK, block(b"y" * CHUNK))
    with pytest.raises(ProtocolError, match="missing file blocks"):
        files.accept(SENDER, FILE_END, IDENTITY)
    with pytest.raises(ProtocolError, match="file metadata changed"):
        files.accept(SENDER, FILE_BEGIN, begin(data, sha256=bytes(32)))
    assert not list(files.inbox.iterdir())


def test_whole_file_digest_mismatch_and_sender_isolation(store):
    files, _ = store
    files.accept(SENDER, FILE_BEGIN, begin(b"x"))
    with pytest.raises(ProtocolError, match="reservation not found"):
        files.accept(b"z" * 32, FILE_BLOCK, block(b"x"))
    files.accept(SENDER, FILE_BLOCK, block(b"y"))
    with pytest.raises(ProtocolError) as error:
        files.accept(SENDER, FILE_END, IDENTITY)
    assert error.value.code == "BAD_HASH"
    assert not list(files.inbox.iterdir())


def test_quota_and_deadline_release_temporary_file(store):
    files, now = store
    with pytest.raises(ProtocolError, match="quota"):
        files.accept(SENDER, FILE_BEGIN, begin(b"x" * (CHUNK + 2)))
    files.accept(SENDER, FILE_BEGIN, begin(b"x"))
    files.accept(SENDER, FILE_BLOCK, block(b"x"))
    other = b"z" * 16
    with pytest.raises(ProtocolError, match="quota"):
        files.accept(SENDER, FILE_BEGIN, begin(b"", file_id=other))
    now[0] += 2
    files.cleanup()
    assert not list(files.temp.iterdir())
    with pytest.raises(ProtocolError) as error:
        files.accept(SENDER, FILE_BLOCK, block(b"x"))
    assert error.value.code == "UNKNOWN_FILE"
    assert (
        files.accept(SENDER, FILE_BEGIN, begin(b"x" * (CHUNK + 1), file_id=other))[
            "status"
        ]
        == "ok"
    )


def test_linked_temporary_file_is_rejected_without_writing(store, tmp_path):
    files, _ = store
    files.accept(SENDER, FILE_BEGIN, begin(b"x"))
    (part,) = files.temp.iterdir()
    original = tmp_path / "original"
    original.write_bytes(b"keep")
    part.unlink()
    os.link(original, part)
    with pytest.raises(ProtocolError, match="invalid stored file path"):
        files.accept(SENDER, FILE_BLOCK, block(b"x"))
    assert original.read_bytes() == b"keep"


@pytest.mark.parametrize("suffix", ["", "-journal", "-wal", "-shm"])
def test_linked_history_files_are_rejected_before_sqlite_opens(tmp_path, suffix):
    from overlay.app.history import FileHistory

    original = tmp_path / "original"
    original.write_bytes(b"keep")
    os.link(original, tmp_path / ("app.sqlite" + suffix))
    with pytest.raises(ProtocolError, match="invalid stored file path"):
        FileHistory(tmp_path / "app.sqlite")
    assert original.read_bytes() == b"keep"


def test_recovery_releases_only_expired_irrecoverable_reservations(store):
    files, now = store
    files.accept(SENDER, FILE_BEGIN, begin(b"x"))
    with files.history.connect() as db, db:
        db.execute("UPDATE incoming_files SET state = 'publishing'")
    orphan = files.temp / ("a" * 64 + "-" + "b" * 32 + ".part")
    orphan.touch()
    files.recover()
    assert not orphan.exists()
    now[0] += 2
    files.cleanup()
    with pytest.raises(ProtocolError, match="reservation not found"):
        files.accept(SENDER, FILE_BLOCK, block(b"x"))
    assert not list(files.temp.iterdir()) and not list(files.inbox.iterdir())
    assert files.accept(SENDER, FILE_BEGIN, begin(b"x"))["status"] == "ok"
