from hashlib import sha256
import json

import pytest

from lab.file_scenario import run_files
from overlay.app.files import Files
from overlay.config import AppConfig
from overlay.metrics import Events
from overlay.protocol.frame import FILE_CHUNK_BYTES
from overlay.protocol.schemas import FILE_BEGIN, FILE_BLOCK, FILE_END


@pytest.mark.parametrize("enabled", [False, True])
def test_file_extension_flag_and_retries_over_real_tunnels(
    tmp_path, free_listener_range, enabled
):
    run = run_files(
        tmp_path / "results",
        tmp_path / "state",
        free_listener_range(7),
        enabled=enabled,
        session_samples=31 if enabled else 0,
    )
    manifest = json.loads((run / "manifest.json").read_text())
    assert manifest["status"] == "passed" and manifest["text"]["status"] == "delivered"
    assert len({node["pid"] for node in manifest["nodes"]}) == 7
    if enabled:
        samples = manifest["session_samples"]
        assert (
            len({r["session_id"] for r in samples}) == 1
            and len({r["message_id"] for r in samples}) == 31
        )
        assert (
            sum(
                r["phase"] == "established" and r["status"] == "passed" for r in samples
            )
            == 30
        )
        for sample, blocks in zip(manifest["samples"], (0, 1, 2), strict=True):
            assert sample["digest_matches"] and sample["duplicate_acks"] == 1
            assert sample["unique_blocks"] == sample["stored_blocks"] == blocks
            assert sum(sample["retries"].values()) == 1
    else:
        assert all(sample["result"] == "disabled" for sample in manifest["samples"])
        assert not list((tmp_path / "state").rglob("inbox"))


@pytest.mark.parametrize("after_rename", [False, True])
def test_reopen_publishing_before_and_after_atomic_rename(
    tmp_path, monkeypatch, after_rename
):
    sender, file_id, session_id = b"s" * 32, b"f" * 16, b"a" * 16
    key = {"file_id": file_id, "session_id": session_id}
    data = b"recoverable payload"
    digest = sha256(data).digest()
    begin = key | {
        "name": "display.txt",
        "size": len(data),
        "sha256": digest,
        "chunk_bytes": FILE_CHUNK_BYTES,
        "chunk_count": 1,
    }
    block = key | {"index": 0, "data": data, "block_sha256": digest}

    events = Events(tmp_path / "events.jsonl", sender, "INFO")
    try:
        before = Files(tmp_path, AppConfig(), events)
        before.accept(sender, FILE_BEGIN, begin)
        before.accept(sender, FILE_BLOCK, block)

        def interrupt(db, identity, temporary, destination):
            if after_rename:
                temporary.replace(destination)
            raise OSError("simulated publication interruption")

        monkeypatch.setattr(before, "_install", interrupt)
        with pytest.raises(OSError):
            before.accept(sender, FILE_END, key)
        with before.history.connect() as db:
            assert (
                db.execute("SELECT state FROM incoming_files").fetchone()[0]
                == "publishing"
            )
        restarted = Files(tmp_path, AppConfig(), events)
        restarted.recover()
        for kind, body in ((FILE_BEGIN, begin), (FILE_BLOCK, block), (FILE_END, key)):
            ack = restarted.accept(sender, kind, body | {"session_id": b"b" * 16})
            assert ack["status"] == "duplicate" and ack["session_id"] != session_id
        (final,) = restarted.inbox.iterdir()
        assert (
            final.name == f"{sender.hex()}-{file_id.hex()}"
            and final.read_bytes() == data
        )
        assert not list(restarted.temp.iterdir())
        with restarted.history.connect() as db:
            assert (
                db.execute("SELECT state FROM incoming_files").fetchone()[0]
                == "delivered"
            )
            assert (
                db.execute("SELECT COUNT(*) FROM incoming_file_blocks").fetchone()[0]
                == 1
            )
    finally:
        events.close()
