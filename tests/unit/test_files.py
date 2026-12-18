from hashlib import sha256

import pytest

from overlay.app.files import file_requests, source_metadata
from overlay.config import AppConfig
from overlay.protocol.codec import decode_payload, encode_payload
from overlay.protocol.frame import (
    FILE_CHUNK_BYTES as CHUNK,
    MAX_FILE_BYTES,
    ProtocolError,
)
from overlay.protocol.schemas import (
    FILE_ACK,
    FILE_BEGIN,
    FILE_BLOCK,
    FILE_END,
    file_chunk_count,
    validate_payload,
)


@pytest.mark.parametrize(
    ("size", "lengths"), [(0, []), (1, [1]), (CHUNK, [CHUNK]), (CHUNK + 1, [CHUNK, 1])]
)
def test_source_blocks_and_wire_round_trip(tmp_path, size, lengths):
    source = tmp_path / "name-1.txt"
    payload = b"x" * size
    source.write_bytes(payload)
    metadata = source_metadata(source, MAX_FILE_BYTES)
    requests = list(file_requests(source, metadata))
    assert metadata["sha256"] == sha256(payload).digest()
    assert metadata["chunk_count"] == len(lengths)
    assert requests[0][0] == FILE_BEGIN and requests[-1][0] == FILE_END
    blocks = [body for kind, body in requests if kind == FILE_BLOCK]
    assert [len(block["data"]) for block in blocks] == lengths
    assert b"".join(block["data"] for block in blocks) == payload
    for kind, body in requests:
        body = {"session_id": bytes(16), "file_id": bytes(16), **body}
        validate_payload(kind, body)
        assert decode_payload(encode_payload(body), kind=kind) == body


def test_size_boundary(tmp_path):
    source = tmp_path / "limit"
    with source.open("wb") as stream:
        stream.truncate(MAX_FILE_BYTES)
    metadata = source_metadata(source, AppConfig().max_file_bytes)
    assert metadata["chunk_count"] == 1366
    validate_payload(
        FILE_BEGIN, metadata | {"file_id": bytes(16), "session_id": bytes(16)}
    )
    with source.open("r+b") as stream:
        stream.truncate(MAX_FILE_BYTES + 1)
    with pytest.raises(ProtocolError) as error:
        source_metadata(source, MAX_FILE_BYTES)
    assert error.value.code == "LIMIT"
    assert file_chunk_count(MAX_FILE_BYTES) == 1366
    with pytest.raises(ValueError):
        AppConfig(max_file_bytes=MAX_FILE_BYTES + 1)


def test_only_block_ack_has_an_index():
    common = {"session_id": bytes(16), "file_id": bytes(16), "status": "duplicate"}
    validate_payload(FILE_ACK, common | {"phase": "block", "index": 0})
    for bad in (
        {"phase": "block"},
        {"phase": "begin", "index": 0},
        {"phase": "end", "index": 1},
    ):
        with pytest.raises(ProtocolError):
            validate_payload(FILE_ACK, common | bad)
