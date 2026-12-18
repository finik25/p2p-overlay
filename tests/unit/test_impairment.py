import asyncio
import json

from lab.runner import ROOT, _node_config
from overlay.config import ImpairmentConfig, load_config, load_profile
from overlay.metrics import Events
from overlay.transport.impairment import ImpairedStream, ImpairmentController


class MemoryByteStream:
    def __init__(self):
        self.output = bytearray()
        self.closed = False

    async def read(self, size):
        return b""

    def write(self, data):
        if self.closed:
            raise ConnectionResetError("closed")
        self.output.extend(data)

    async def drain(self):
        await asyncio.sleep(0)

    async def close(self):
        self.closed = True


def test_fixed_seed_reproduces_segment_delay_loss_and_order(tmp_path):
    model = ImpairmentConfig(
        enabled=True,
        delay_ms=4,
        jitter_ms=3,
        drop_rate=0.45,
        virtual_segment_bytes=3,
        retry_delay_ms=1,
        max_attempts=12,
        seed=771,
    )

    async def run(label):
        virtual_ms = [0.0]

        async def virtual_sleep(seconds):
            virtual_ms[0] += seconds * 1000

        path = tmp_path / f"{label}.jsonl"
        events = Events(path, bytes.fromhex("01" * 32), "INFO")
        underlying = MemoryByteStream()
        controller = ImpairmentController(model, sleep=virtual_sleep)
        stream = controller.wrap(
            underlying,
            events,
            direction="out",
            connection_id="fixed",
            local_id=b"l" * 32,
            peer_id=b"p" * 32,
        )
        assert isinstance(stream, ImpairedStream)
        stream.write(b"ordered-ciphertext")
        await stream.drain()
        await stream.close()
        events.close()
        rows = [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]
        stable = [
            {
                key: value
                for key, value in row.items()
                if key not in ("time", "monotonic_ns", "node_id")
            }
            for row in rows
        ]
        return bytes(underlying.output), stable, virtual_ms[0]

    first = asyncio.run(run("first"))
    second = asyncio.run(run("second"))
    assert first == second
    assert first[0] == b"ordered-ciphertext"
    assert any(row["event"] == "impairment_drop" for row in first[1])
    assert any(row["event"] == "impairment_delay" for row in first[1])
    assert first[2] > 0
    assert [
        row["segment_index"]
        for row in first[1]
        if row["event"] == "impairment_delivery"
    ] == [0, 1, 2, 3, 4, 5]


def test_disabled_and_zero_model_bypass_without_wrapping(tmp_path):
    events = Events(tmp_path / "events.jsonl", b"n" * 32, "INFO")
    try:
        for model in (ImpairmentConfig(), ImpairmentConfig(enabled=True)):
            stream = MemoryByteStream()
            assert (
                ImpairmentController(model).wrap(
                    stream,
                    events,
                    direction="out",
                    connection_id="noop",
                    local_id=b"l" * 32,
                    peer_id=b"p" * 32,
                )
                is stream
            )
    finally:
        events.close()


def test_profile_inherits_baseline_and_effective_node_config(tmp_path, run_authority):
    profile = load_profile(ROOT / "configs" / "impairment.toml")
    assert profile["app"]["files_enabled"] is False
    assert profile["transport"]["impairment"]["drop_rate"] == 0.1
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    state = tmp_path / "state" / "node"
    path = _node_config(
        config_dir,
        state,
        0,
        19_731,
        None,
        security=run_authority.config,
        app={**profile["app"], "files_enabled": True},
        transport_impairment=profile["transport"]["impairment"],
    )
    config = load_config(path)
    assert config.app.files_enabled is True
    assert config.transport.impairment.active
    assert config.transport.impairment.seed == 20261209


def test_impaired_stream_preserves_order_across_multiple_drains(tmp_path):
    async def scenario():
        events = Events(tmp_path / "events.jsonl", b"n" * 32, "INFO")
        underlying = MemoryByteStream()
        config = ImpairmentConfig(
            enabled=True, delay_ms=1, virtual_segment_bytes=2, seed=2
        )
        stream = ImpairmentController(config).wrap(
            underlying,
            events,
            direction="out",
            connection_id="two-drains",
            local_id=b"l" * 32,
            peer_id=b"p" * 32,
        )
        stream.write(b"abc")
        await stream.drain()
        stream.write(b"defg")
        await stream.drain()
        await stream.close()
        events.close()
        return bytes(underlying.output)

    assert asyncio.run(scenario()) == b"abcdefg"
