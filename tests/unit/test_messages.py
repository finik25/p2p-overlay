import pytest

from overlay.app.history import MessageHistory
from overlay.protocol.frame import MessageType, ProtocolError
from overlay.protocol.schemas import validate_payload


def test_history_deduplication_does_not_depend_on_session_or_process(tmp_path):
    path = tmp_path / "app.sqlite"
    message_id = bytes(16)
    sender, other = bytes(32), b"b" * 32
    history = MessageHistory(path)
    try:
        assert history.accept(sender, message_id, "текст") == "delivered"
        history.reserve(other, message_id, "исходящее")
        assert history.snapshot()["outgoing"][0]["status"] == "pending"
    finally:
        history.close()
    reopened = MessageHistory(path)
    try:
        assert reopened.accept(sender, message_id, "текст") == "duplicate"
        assert reopened.accept(other, message_id, "текст") == "delivered"
        reopened.reserve(other, message_id, "исходящее")
        reopened.confirm(message_id, "duplicate")
        assert len(reopened.snapshot()["incoming"]) == 2
        assert reopened.snapshot()["outgoing"][0]["status"] == "duplicate"
        with pytest.raises(ProtocolError, match="different content"):
            reopened.accept(sender, message_id, "изменённый текст")
        with pytest.raises(ProtocolError, match="already reserved"):
            reopened.reserve(sender, message_id, "исходящее")
        assert reopened.snapshot()["incoming"][0]["text"] == "текст"
    finally:
        reopened.close()


def test_e2e_payloads_require_exact_ids_and_count_utf8_bytes():
    opening = {
        "session_id": bytes(16),
        "tunnel_id": bytes(16),
        "source_id": bytes(32),
        "destination_id": bytes(32),
    }
    validate_payload(MessageType.SESSION_OPEN, opening)
    validate_payload(MessageType.SESSION_OK, opening)
    with pytest.raises(ProtocolError):
        validate_payload(MessageType.SESSION_OPEN, {**opening, "tunnel_id": bytes(15)})
    message = {"session_id": bytes(16), "message_id": bytes(16), "text": "я" * 16384}
    validate_payload(MessageType.APP_MESSAGE, message)
    with pytest.raises(ProtocolError):
        validate_payload(
            MessageType.APP_MESSAGE, {**message, "text": message["text"] + "a"}
        )
    validate_payload(
        MessageType.APP_ACK,
        {
            **{k: message[k] for k in ("session_id", "message_id")},
            "status": "duplicate",
        },
    )
