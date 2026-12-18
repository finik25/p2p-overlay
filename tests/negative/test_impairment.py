import asyncio
import json
import random
from pathlib import Path

import pytest

from overlay.config import ImpairmentConfig, load_config
from overlay.metrics import Events
from overlay.transport.impairment import ImpairedStream, ImpairmentController


class Sink:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    async def read(self, size):
        return b""

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None

    async def close(self):
        self.closed = True


def test_close_wakes_delayed_and_queued_drain(tmp_path):
    async def scenario():
        entered = asyncio.Event()

        async def hold(delay):
            entered.set()
            await asyncio.Event().wait()

        events = Events(tmp_path / "events.jsonl", b"n" * 32, "INFO")
        try:
            sink = Sink()
            controller = ImpairmentController(
                ImpairmentConfig(enabled=True, delay_ms=1000), sleep=hold
            )
            stream = controller.wrap(
                sink,
                events,
                direction="out",
                connection_id="delay",
                local_id=b"a",
                peer_id=b"b",
            )
            stream.write(b"queued")
            drains = [asyncio.create_task(stream.drain()) for _ in range(2)]
            await entered.wait()
            await stream.close()
            results = await asyncio.wait_for(
                asyncio.gather(*drains, return_exceptions=True), 1
            )
            assert all(isinstance(exc, ConnectionAbortedError) for exc in results)
            assert sink.closed and not sink.data
        finally:
            events.close()

    asyncio.run(scenario())


def test_retry_limit_update_cannot_silently_discard_segment(tmp_path):
    async def scenario():
        events = Events(tmp_path / "events.jsonl", b"n" * 32, "INFO")
        try:

            async def increase_limit(delay):
                controller.update(events, "test", max_attempts=3)

            config = ImpairmentConfig(enabled=True, drop_rate=0.999999, max_attempts=2)
            controller = ImpairmentController(config, sleep=increase_limit)
            sink = Sink()
            stream = controller.wrap(
                sink,
                events,
                direction="out",
                connection_id="test",
                local_id=b"a",
                peer_id=b"b",
            )
            stream.write(b"pending")
            with pytest.raises(ConnectionResetError):
                await stream.drain()
            assert sink.closed and not sink.data
        finally:
            events.close()

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "settings",
    [
        {"drop_rate": -0.01},
        {"drop_rate": 1},
        {"drop_rate": 1.01},
        {"delay_ms": -1},
        {"jitter_ms": -1},
        {"retry_delay_ms": -1},
        {"virtual_segment_bytes": 0},
        {"max_attempts": 0},
        {"seed": -1},
    ],
)
def test_rejects_invalid_model_parameters(settings):
    with pytest.raises(ValueError):
        ImpairmentConfig(**settings)


@pytest.mark.parametrize("setting", ["drop_rate = 1.0", "delay_ms = -1"])
def test_rejects_invalid_toml_transport_impairment(tmp_path, setting):
    source = (Path(__file__).parents[2] / "configs" / "node.toml").read_text(
        encoding="utf-8"
    )
    path = tmp_path / "bad.toml"
    path.write_text(
        source + "\n[transport.impairment]\nenabled = true\n" + setting + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_config(path)


def test_retry_exhaustion_closes_connection_and_records_reason(tmp_path):
    async def scenario():
        path = tmp_path / "events.jsonl"
        events = Events(path, b"n" * 32, "INFO")
        sink = Sink()
        config = ImpairmentConfig(
            enabled=True,
            drop_rate=0.999999,
            virtual_segment_bytes=3,
            max_attempts=1,
            seed=3,
        )
        stream = ImpairedStream(
            sink,
            ImpairmentController(config),
            events,
            direction="out",
            connection_id="exhaust",
            peer_id=b"p" * 32,
            rng=random.Random(1),
        )
        with pytest.raises(ConnectionResetError, match="retry exhaustion"):
            stream.write(b"ciphertext")
            await stream.drain()
        assert sink.closed and stream._failed
        events.close()
        return [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]

    rows = asyncio.run(scenario())
    assert any(row["event"] == "impairment_drop" for row in rows)
    assert any(row["event"] == "impairment_exhausted" for row in rows)


def test_closing_with_queued_data_discards_it_and_rejects_drain(tmp_path):
    async def scenario():
        events = Events(tmp_path / "events.jsonl", b"n" * 32, "INFO")
        sink = Sink()
        config = ImpairmentConfig(enabled=True, delay_ms=1, seed=1)
        stream = ImpairedStream(
            sink,
            ImpairmentController(config),
            events,
            direction="out",
            connection_id="close-queued",
            peer_id=b"p" * 32,
            rng=random.Random(1),
        )
        stream.write(b"q" * (256 * 1024))
        await stream.close()
        with pytest.raises(ConnectionAbortedError):
            await stream.drain()
        events.close()
        return bytes(sink.data), stream._pending

    payload, pending = asyncio.run(scenario())
    assert payload == b"" and pending == bytearray()
