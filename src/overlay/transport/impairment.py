"""Deterministic, bounded impairments for the outbound encrypted byte stream.

Each TLS ciphertext segment is delayed and subjected to a probabilistic
transmission attempt. A dropped attempt is retried in order before bytes reach
TCP. Exhaustion closes the link, which gives the protocol its normal failure
and route-recovery signal without corrupting the TLS byte stream.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import random
from typing import TYPE_CHECKING

from ..metrics import Events

if TYPE_CHECKING:
    from .stream import ByteStream


_MAX_QUEUED_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class ImpairmentConfig:
    enabled: bool = False
    delay_ms: int = 0
    jitter_ms: int = 0
    drop_rate: float = 0.0
    virtual_segment_bytes: int = 1200
    retry_delay_ms: int = 100
    max_attempts: int = 5
    seed: int = 0

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("invalid impairment enabled flag")
        for field in ("delay_ms", "jitter_ms", "retry_delay_ms"):
            value = getattr(self, field)
            if type(value) is not int or not 0 <= value <= 120_000:
                raise ValueError(f"invalid impairment {field}")
        if (
            isinstance(self.drop_rate, bool)
            or not isinstance(self.drop_rate, (int, float))
            or not 0 <= self.drop_rate < 1
        ):
            raise ValueError("invalid impairment drop_rate")
        if (
            type(self.virtual_segment_bytes) is not int
            or not 1 <= self.virtual_segment_bytes <= 65_536
        ):
            raise ValueError("invalid impairment virtual_segment_bytes")
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 100:
            raise ValueError("invalid impairment max_attempts")
        if type(self.seed) is not int or not 0 <= self.seed < 2**64:
            raise ValueError("invalid impairment seed")

    @property
    def active(self) -> bool:
        return self.enabled and bool(self.delay_ms or self.jitter_ms or self.drop_rate)


class ImpairmentController:
    """Share a validated model with all encrypted connections owned by a node."""

    def __init__(
        self,
        config: ImpairmentConfig,
        *,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._config = config
        self._sleep = sleep or asyncio.sleep
        self._connection_counts: dict[str, int] = {}

    @property
    def config(self) -> ImpairmentConfig:
        return self._config

    def update(self, events: Events, connection_id: str, **changes) -> ImpairmentConfig:
        allowed = {
            "delay_ms",
            "jitter_ms",
            "drop_rate",
            "retry_delay_ms",
            "max_attempts",
            "seed",
        }
        if changes.keys() - allowed:
            raise ValueError("invalid impairment update fields")
        updated = replace(self._config, **changes)
        self._config = updated
        events.impairment(
            "impairment_model_update", connection_id, "local", **asdict(updated)
        )
        return updated

    def wrap(
        self,
        stream: ByteStream,
        events: Events,
        *,
        direction: str,
        connection_id: str,
        local_id: bytes,
        peer_id: bytes,
    ) -> ByteStream:
        config = self._config
        if not config.active:
            return stream
        # A stable per-direction ordinal avoids process-randomized hash() and
        # makes fixed-seed runs reproducible without deriving randomness from IDs.
        connection_index = self._connection_counts.get(direction, 0)
        self._connection_counts[direction] = connection_index + 1
        material = (
            config.seed.to_bytes(8, "big")
            + direction.encode("ascii")
            + connection_index.to_bytes(8, "big")
        )
        stream_seed = int.from_bytes(sha256(material).digest()[:8], "big")
        events.impairment(
            "impairment_model",
            connection_id,
            direction,
            peer_id=peer_id.hex(),
            connection_index=connection_index,
            **asdict(config),
        )
        return ImpairedStream(
            stream,
            self,
            events,
            direction=direction,
            connection_id=connection_id,
            peer_id=peer_id,
            rng=random.Random(stream_seed),
            sleep=self._sleep,
        )


class ImpairedStream:
    """Ordered ByteStream wrapper with a bounded ciphertext queue."""

    def __init__(
        self,
        stream: ByteStream,
        controller: ImpairmentController,
        events: Events,
        *,
        direction: str,
        connection_id: str,
        peer_id: bytes,
        rng: random.Random,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._stream = stream
        self._controller = controller
        self._events = events
        self._direction = direction
        self._connection_id = connection_id
        self._peer_id = peer_id
        self._rng = rng
        self._sleep = sleep or asyncio.sleep
        self._pending = bytearray()
        self._drain_lock = asyncio.Lock()
        self._segment_index = 0
        self._closed = False
        self._failed = False
        self._delay = None

    async def read(self, size: int) -> bytes:
        return await self._stream.read(size)

    def write(self, data: bytes) -> None:
        if self._closed or self._failed:
            raise ConnectionAbortedError("impaired stream closed")
        if len(self._pending) + len(data) > _MAX_QUEUED_BYTES:
            raise BufferError("impaired stream queue limit")
        self._pending.extend(data)

    async def _pause(self, milliseconds: float) -> None:
        if milliseconds > 0:
            self._delay = asyncio.ensure_future(self._sleep(milliseconds / 1000))
            try:
                await self._delay
            except asyncio.CancelledError:
                if self._closed:
                    raise ConnectionAbortedError("impaired stream closed") from None
                raise
            finally:
                self._delay = None

    async def _send_segment(
        self, data: bytes, segment_index: int, initial_delay_ms: float = 0.0
    ) -> None:
        dropped_attempts = 0
        total_delay_ms = initial_delay_ms
        config = self._controller.config
        for attempt in range(1, config.max_attempts + 1):
            if self._closed:
                raise ConnectionAbortedError("impaired stream closed")
            dropped = self._rng.random() < config.drop_rate
            if dropped:
                dropped_attempts += 1
                self._events.impairment(
                    "impairment_drop",
                    self._connection_id,
                    self._direction,
                    peer_id=self._peer_id.hex(),
                    segment_index=segment_index,
                    attempt=attempt,
                    bytes=len(data),
                    drop_rate=config.drop_rate,
                )
                if attempt < config.max_attempts:
                    await self._pause(config.retry_delay_ms)
                    total_delay_ms += config.retry_delay_ms
                    continue
                self._events.impairment(
                    "impairment_exhausted",
                    self._connection_id,
                    self._direction,
                    level="WARNING",
                    peer_id=self._peer_id.hex(),
                    segment_index=segment_index,
                    attempts=attempt,
                    bytes=len(data),
                )
                raise ConnectionResetError("impaired link retry exhaustion")
            self._stream.write(data)
            await self._stream.drain()
            self._events.impairment(
                "impairment_delivery",
                self._connection_id,
                self._direction,
                peer_id=self._peer_id.hex(),
                segment_index=segment_index,
                attempts=attempt,
                dropped_attempts=dropped_attempts,
                bytes=len(data),
                delay_ms=round(total_delay_ms, 3),
            )
            return

    async def drain(self) -> None:
        if self._closed or self._failed:
            raise ConnectionAbortedError("impaired stream closed")
        async with self._drain_lock:
            if self._closed or self._failed:
                raise ConnectionAbortedError("impaired stream closed")
            try:
                config = self._controller.config
                jitter = (
                    self._rng.uniform(-config.jitter_ms, config.jitter_ms)
                    if config.jitter_ms
                    else 0.0
                )
                delay_ms = max(0.0, config.delay_ms + jitter)
                if self._pending and delay_ms:
                    self._events.impairment(
                        "impairment_delay",
                        self._connection_id,
                        self._direction,
                        peer_id=self._peer_id.hex(),
                        segment_index=self._segment_index,
                        attempt=1,
                        bytes=len(self._pending),
                        delay_ms=round(delay_ms, 3),
                    )
                    await self._pause(delay_ms)
                    if self._closed:
                        raise ConnectionAbortedError("impaired stream closed")
                first = True
                while self._pending:
                    segment_size = min(
                        len(self._pending),
                        self._controller.config.virtual_segment_bytes,
                    )
                    segment = bytes(self._pending[:segment_size])
                    await self._send_segment(
                        segment, self._segment_index, delay_ms if first else 0.0
                    )
                    if self._closed:
                        raise ConnectionAbortedError("impaired stream closed")
                    first = False
                    del self._pending[:segment_size]
                    self._segment_index += 1
            except asyncio.CancelledError:
                self._failed = True
                self._pending.clear()
                await asyncio.shield(self._stream.close())
                raise
            except (OSError, BufferError):
                self._failed = True
                self._pending.clear()
                await self._stream.close()
                raise

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._delay is not None:
            self._delay.cancel()
        self._pending.clear()
        await self._stream.close()
