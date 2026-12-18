"""Periodic TTL cleanup, bucket refresh and owner publication."""

import asyncio
from collections.abc import Awaitable, Callable
from secrets import randbits

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..config import DhtConfig
from ..metrics import Events
from ..protocol.frame import ProtocolError
from .records import create_record, record_key
from .routing import RoutingTable, id_number
from .store import RecordService, ReplicationResult


class Maintenance:
    def __init__(
        self,
        config: DhtConfig,
        identity: Ed25519PrivateKey,
        service: RecordService,
        routing: RoutingTable,
        refresh_lookup: Callable[[bytes], Awaitable[object]],
        events: Events,
    ) -> None:
        self.config = config
        self.identity = identity
        self.service = service
        self.routing = routing
        self.refresh_lookup = refresh_lookup
        self.events = events
        self.key = record_key(routing.local_id)
        self._publishing = asyncio.Lock()
        self._refreshed: dict[int, int] = {}
        self._tasks: list[asyncio.Task] = []

    def start(self) -> None:
        if not self._tasks:
            self._tasks = [
                asyncio.create_task(
                    self._periodic(self.config.cleanup_s, self.cleanup)
                ),
                asyncio.create_task(
                    self._periodic(self.config.refresh_s, self.refresh)
                ),
                asyncio.create_task(
                    self._periodic(self.config.republish_s, self.publish_owner)
                ),
            ]

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def _periodic(
        self, interval: int, action: Callable[[], Awaitable[object]]
    ) -> None:
        loop = asyncio.get_running_loop()
        due = loop.time() + interval
        while True:
            await asyncio.sleep(max(0, due - loop.time()))
            try:
                await action()
            except ProtocolError as exc:
                self.events.emit(
                    "maintenance_rejected", reason=exc.code, action=action.__name__
                )
            due += interval
            if due < loop.time():
                due = loop.time()

    async def cleanup(self) -> int:
        removed = self.service.store.cleanup()
        self.events.emit("record_cleanup", removed=removed)
        return removed

    async def refresh(self) -> int | None:
        now = self.service.store.now_ms()
        age = {
            index: max(last_verified, self._refreshed.get(index, 0))
            for index, last_verified in self.routing.verified_buckets().items()
        }
        if not age:
            return None
        index = min(age, key=age.__getitem__)
        if now - age[index] < self.config.refresh_s * 1000:
            return None
        self._refreshed[index] = now
        target_number = id_number(self.routing.local_id) ^ (
            (1 << index) | randbits(index)
        )
        target = target_number.to_bytes(32, "big")
        self.events.emit("bucket_refresh", bucket=index, target_id=target.hex())
        await self.refresh_lookup(target)
        return index

    async def publish_owner(self) -> tuple[dict, ReplicationResult]:
        async with self._publishing:
            local = self.service.local
            sequence = self.service.store.reserve_sequence(self.key)
            record = create_record(
                self.identity,
                [{"host": local.host, "port": local.port}],
                sequence,
                self.service.store.now_ms(),
                self.config.ttl_s,
            )
            result = await self.service.put(self.key, record, self.config.ttl_s)
            self.events.record(
                "owner_republished",
                self.key,
                sequence_number=sequence,
                success=result.success,
            )
            return record, result
