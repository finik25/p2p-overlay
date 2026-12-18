from hashlib import sha256
from random import Random

import pytest

from overlay.config import TransportConfig
from overlay.protocol.codec import decode_payload, encode_payload
from overlay.protocol.frame import (
    HEADER_SIZE,
    MAX_FRAME_PAYLOAD,
    FrameDecoder,
    MessageType,
    ProtocolError,
    encode_frame,
)
from overlay.protocol.schemas import validate_payload


REQUEST_ID = bytes(range(16))


def test_t1_1_fixed_header_and_full_roundtrip():
    payload = bytes(160)
    encoded = encode_frame(MessageType.PING, REQUEST_ID, payload)
    assert HEADER_SIZE == 24
    assert encoded[:HEADER_SIZE] == bytes.fromhex(
        "01 01 0000 000102030405060708090a0b0c0d0e0f 000000a0"
    )
    decoder = FrameDecoder()
    (frame,) = decoder.feed(encoded)
    assert (frame.header.version, frame.header.type, frame.header.flags) == (
        1,
        MessageType.PING,
        0,
    )
    assert (frame.header.request_id, frame.header.payload_length, frame.payload) == (
        REQUEST_ID,
        160,
        payload,
    )
    decoder.finish()


@pytest.mark.parametrize("cut", [1, 23, 24, 25])
def test_t1_2_t1_3_partial_header_or_payload(cut):
    encoded = encode_frame(MessageType.PING, REQUEST_ID, b"xyz")
    decoder = FrameDecoder()
    assert not list(decoder.feed(encoded[:cut]))
    (frame,) = decoder.feed(encoded[cut:])
    assert frame.payload == b"xyz"


def test_t1_4_coalesced_frames():
    payloads = [b"", b"abc", b"d"]
    encoded = b"".join(
        encode_frame(MessageType.PING, REQUEST_ID, payload) for payload in payloads
    )
    assert [frame.payload for frame in FrameDecoder().feed(encoded)] == payloads


@pytest.mark.parametrize("seed", [0, 7, 42])
def test_t1_5_hundred_randomly_partitioned_frames(seed):
    rng = Random(seed)
    payloads = [rng.randbytes(length) for length in range(100)]
    wire = b"".join(
        encode_frame(MessageType.PING, index.to_bytes(16, "big"), payload)
        for index, payload in enumerate(payloads)
    )
    decoder = FrameDecoder()
    frames = []
    offset = 0
    while offset < len(wire):
        size = rng.randint(1, 137)
        frames.extend(decoder.feed(wire[offset : offset + size]))
        offset += size
    decoder.finish()
    assert [frame.payload for frame in frames] == payloads
    assert [int.from_bytes(frame.header.request_id, "big") for frame in frames] == list(
        range(100)
    )


@pytest.mark.parametrize("length", [0, MAX_FRAME_PAYLOAD])
def test_frame_limit_inclusive(length):
    (frame,) = FrameDecoder().feed(
        encode_frame(MessageType.PING, REQUEST_ID, bytes(length))
    )
    assert frame.header.payload_length == len(frame.payload) == length


def test_t1_6_oversize_is_rejected_from_header_alone():
    length = MAX_FRAME_PAYLOAD + 1
    header = bytes.fromhex("01010000") + REQUEST_ID + length.to_bytes(4, "big")
    with pytest.raises(ProtocolError, match="payload length"):
        list(FrameDecoder().feed(header))
    with pytest.raises(ProtocolError, match="payload length"):
        encode_frame(MessageType.PING, REQUEST_ID, bytes(length))


def test_configuration_caps_versions_and_hard_limit():
    with pytest.raises(ValueError, match="PROTOCOL_VERSION"):
        TransportConfig(PROTOCOL_VERSION=2)
    with pytest.raises(ValueError, match="MAX_FRAME_PAYLOAD"):
        TransportConfig(MAX_FRAME_PAYLOAD=65_537)
    decoder = FrameDecoder(max_payload=1)
    with pytest.raises(ProtocolError, match="payload length"):
        list(
            decoder.feed(
                encode_frame(MessageType.PING, REQUEST_ID, b"ab")[:HEADER_SIZE]
            )
        )


def test_cbor_length_first_order_and_byte_fields():
    body = {"aa": 1, "b": b"z"}
    assert encode_payload(body) == bytes.fromhex("a2 6162 417a 626161 01")
    assert decode_payload(encode_payload(body)) == body


def test_schema_checks_the_supplied_public_key():
    public_key = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    sender = {
        "identity_algorithm": "Ed25519",
        "identity_public_key": public_key,
        "node_id": sha256(public_key).digest(),
        "host": "127.0.0.1",
        "port": 9101,
    }
    body = {"sender": sender, "timestamp_ms": 1000}
    validate_payload(MessageType.PING, body)
    with pytest.raises(ProtocolError, match="node id"):
        validate_payload(
            MessageType.PING, {**body, "sender": {**sender, "node_id": bytes(32)}}
        )
