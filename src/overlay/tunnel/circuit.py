"""Circuit construction, forwarding, failure detection and recovery."""

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from secrets import token_bytes
from time import time_ns

from ..config import TunnelConfig
from ..dht.routing import Contact
from ..metrics import Events
from ..protocol.frame import Frame, MessageType, ProtocolError
from ..protocol.schemas import (
    ACK,
    BUILD,
    BUILD_FAIL,
    BUILD_OK,
    CLOSE,
    DATA,
    PROBE,
    PROBE_OK,
)
from ..transport.stream import FramedConnection
from .route import Route, RouteSelector, RouteUnavailable
from .stream import FragmentQueue, HopLink, Reply, TunnelStream


class State(StrEnum):
    BUILDING = "BUILDING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    CLOSING = "CLOSING"
    DEAD = "DEAD"


_TRANSITIONS = {
    State.BUILDING: {State.ACTIVE, State.CLOSING},
    State.ACTIVE: {State.DEGRADED, State.CLOSING},
    State.DEGRADED: {State.CLOSING},
    State.CLOSING: {State.DEAD},
    State.DEAD: set(),
}


class BuildFailed(RouteUnavailable):
    def __init__(self, reason: str, failed_id: bytes) -> None:
        super().__init__(reason)
        self.reason = reason
        self.failed_id = failed_id


def validate_confirmation(route: Route, index: int, reply: Reply) -> None:
    suffix = route.ids[index:]
    kind, body = reply
    if kind == BUILD_FAIL:
        if body["failed_id"] not in suffix:
            raise ProtocolError("BAD_PEER", "invalid failed hop")
        raise BuildFailed(body["reason"], body["failed_id"])
    if tuple(body["confirmed"]) != suffix:
        raise ProtocolError("BAD_PEER", "invalid confirmed tunnel suffix")


@dataclass(eq=False, slots=True)
class Circuit:
    tunnel_id: bytes
    route: Route
    index: int
    expires_at: int
    state: State = State.BUILDING
    previous: HopLink | None = None
    following: HopLink | None = None
    offsets: dict[HopLink, int] = field(default_factory=dict)
    queues: dict[HopLink, FragmentQueue] = field(default_factory=dict)
    tasks: list[asyncio.Task] = field(default_factory=list)
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    dead: asyncio.Event = field(default_factory=asyncio.Event)
    stream: TunnelStream | None = None
    e2e_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    e2e_connection: FramedConnection | None = None
    replacement: asyncio.Future | None = None

    def transition(self, state: State) -> None:
        if state not in _TRANSITIONS[self.state]:
            raise ValueError(f"invalid tunnel transition {self.state} -> {state}")
        self.state = state

    def as_json(self) -> dict:
        return self.handle().as_json()

    def handle(self) -> "TunnelHandle":
        return TunnelHandle(
            self.tunnel_id, self.route, self.index, self.expires_at, self.state
        )

    def build_body(self) -> dict:
        return {
            "tunnel_id": self.tunnel_id,
            "route": [contact.wire() for contact in self.route.contacts],
            "index": self.index + 1,
            "expires_at": self.expires_at,
            "max_hops": self.route.max_hops,
        }


@dataclass(frozen=True, slots=True)
class TunnelHandle:
    tunnel_id: bytes
    route: Route
    index: int
    expires_at: int
    state: State

    def as_json(self) -> dict:
        return {
            "tunnel_id": self.tunnel_id.hex(),
            "route": self.route.as_json(),
            "index": self.index,
            "state": self.state.value,
            "expires_at": self.expires_at,
            "max_hops": self.route.max_hops,
        }


def _now_ms() -> int:
    return time_ns() // 1_000_000


class TunnelManager:
    def __init__(
        self,
        config: TunnelConfig,
        selector: RouteSelector,
        connect: Callable[[Contact], Awaitable[FramedConnection]],
        probe: Callable[[Contact], Awaitable[bool]],
        events: Events,
        *,
        hop_timeout_s: float,
    ) -> None:
        self.config = config
        self.selector = selector
        self.local = selector.local
        self.connect = connect
        self.probe = probe
        self.events = events
        self.hop_timeout_s = hop_timeout_s
        self.circuits: dict[bytes, Circuit] = {}
        self.links: dict[HopLink, Circuit] = {}
        self._retired: deque[bytes] = deque(maxlen=256)
        self.history: deque[dict] = deque(maxlen=64)
        self._failed_until: dict[bytes, float] = {}
        self._cleanup: set[asyncio.Task] = set()
        self._recoveries: set[asyncio.Task] = set()
        self._building = asyncio.Lock()
        self._closing = False
        self.on_destination: Callable[[Circuit], None] | None = None
        self.observe_relay: Callable[[bytes, bytes, bytes], None] | None = None

    def snapshot(self) -> dict:
        return {
            "circuits": [c.as_json() for c in self.circuits.values()],
            "history": list(self.history),
        }

    def endpoint(self, tunnel_id: bytes) -> TunnelStream:
        circuit = self.circuits.get(tunnel_id)
        if (
            circuit is None
            or circuit.state is not State.ACTIVE
            or circuit.stream is None
        ):
            raise RouteUnavailable("active_tunnel_endpoint_required")
        return circuit.stream

    def _reserve(self, circuit: Circuit) -> None:
        if (
            self._closing
            or len(self.circuits) >= 64
            or circuit.tunnel_id in self.circuits
            or circuit.tunnel_id in self._retired
        ):
            raise ProtocolError("LIMIT", "tunnel capacity or reused ID")
        self.circuits[circuit.tunnel_id] = circuit
        self._state(circuit, reason="build_started")

    def _state(
        self, circuit: Circuit, *, reason: str, state: State | None = None
    ) -> None:
        if state is not None:
            circuit.transition(state)
        row = {**circuit.as_json(), "reason": reason}
        self.history.append(row)
        self.events.emit("tunnel_state", **row)

    def _make_link(self, connection: FramedConnection) -> HopLink:
        idle = max(
            self.config.build_timeout_s + 1,
            self.config.heartbeat_s * (self.config.missed_heartbeats + 2),
        )
        return HopLink(connection, self.hop_timeout_s, idle, self._handle, self._lost)

    async def accept(self, connection: FramedConnection, first: Frame) -> None:
        if first.header.type != BUILD:
            raise ProtocolError("BAD_FRAME", "first tunnel frame must be BUILD")
        link = self._make_link(connection)
        link.start(first)
        try:
            (result,) = await asyncio.gather(link.task, return_exceptions=True)
            if isinstance(result, Exception):
                raise result
        finally:
            await link.close()

    async def build(self, destination: bytes) -> Circuit:
        async with self._building:
            if self._closing:
                raise RouteUnavailable("tunnel manager closed")
            for circuit in self.circuits.values():
                if circuit.index == 0 and circuit.state is State.ACTIVE:
                    if circuit.route.ids[-1] == destination:
                        return circuit
                    raise RouteUnavailable("active_origin_tunnel_limit")
            async with asyncio.timeout(self.config.build_timeout_s):
                for attempt in (1, 2):
                    try:
                        return await self._build(destination)
                    except BuildFailed as exc:
                        if (
                            self._closing
                            or exc.failed_id == destination
                            or exc.reason not in ("HOP_FAILED", "TIMEOUT")
                        ):
                            raise
                        self._failed_until[exc.failed_id] = (
                            asyncio.get_running_loop().time() + 30
                        )
                        self.events.emit(
                            "tunnel_build_retry",
                            attempt=attempt,
                            failed_id=exc.failed_id.hex(),
                            reason=exc.reason,
                        )
                return await self._build(destination)

    async def _build(
        self, destination: bytes, previous: tuple[bytes, ...] = ()
    ) -> Circuit:
        now = asyncio.get_running_loop().time()
        self._failed_until = {
            key: limit for key, limit in self._failed_until.items() if limit > now
        }
        async with asyncio.timeout(self.config.build_timeout_s):
            route = await self.selector.select(
                destination, set(self._failed_until), previous
            )
            if self._closing:
                raise RouteUnavailable("tunnel manager closed")
            circuit = Circuit(
                token_bytes(16), route, 0, _now_ms() + self.config.ttl_s * 1000
            )
            self._reserve(circuit)
            try:
                await self._build_next(circuit)
                self._activate(circuit)
            except (OSError, ProtocolError, asyncio.CancelledError):
                self._finish(circuit, "HOP_FAILED")
                raise
            return circuit

    async def _build_next(self, circuit: Circuit) -> None:
        index = circuit.index + 1
        successor = circuit.route.contacts[index]
        try:
            connection = await self.connect(successor)
        except OSError as exc:
            raise BuildFailed("HOP_FAILED", successor.node_id) from exc
        if circuit.state is not State.BUILDING or self._closing:
            await connection.close("build_cancelled")
            raise BuildFailed("HOP_FAILED", successor.node_id)
        if connection.peer_id != successor.node_id:
            await connection.close("wrong_tunnel_peer")
            raise BuildFailed("BAD_PEER", successor.node_id)
        link = self._make_link(connection)
        circuit.following = link
        self.links[link] = circuit
        link.start()
        try:
            reply = await link.request(
                BUILD, circuit.build_body(), timeout_s=self.config.build_timeout_s
            )
        except OSError as exc:
            raise BuildFailed(
                "TIMEOUT" if isinstance(exc, TimeoutError) else "HOP_FAILED",
                successor.node_id,
            ) from exc
        validate_confirmation(circuit.route, index, reply)

    async def _join(self, link: HopLink, body: dict) -> Reply:
        tunnel_id = body["tunnel_id"]
        circuit = None
        try:
            if link in self.links:
                raise ProtocolError("BAD_FRAME", "second BUILD on dedicated connection")
            route = Route(
                tuple(Contact.from_wire(contact) for contact in body["route"]),
                body["max_hops"],
            )
            if route.max_hops > self.config.max_hops:
                raise ProtocolError("BAD_SCHEMA", "local hop limit exceeded")
            route.verify_position(self.local, body["index"], link.peer_id)
            ttl = (body["expires_at"] - _now_ms()) / 1000
            if not 0 < ttl <= self.config.ttl_s:
                raise ProtocolError("STALE", "invalid tunnel TTL")
            circuit = Circuit(
                tunnel_id, route, body["index"], body["expires_at"], previous=link
            )
            self._reserve(circuit)
            self.links[link] = circuit
            async with asyncio.timeout(min(ttl, self.config.build_timeout_s)):
                if circuit.index + 1 < len(route.contacts):
                    await self._build_next(circuit)
                self._activate(circuit)
            return BUILD_OK, {
                "tunnel_id": tunnel_id,
                "confirmed": list(route.ids[circuit.index :]),
            }
        except BuildFailed as exc:
            reason, failed_id = exc.reason, exc.failed_id
        except ProtocolError as exc:
            reason = "BAD_PEER" if exc.code == "BAD_PEER" else "BAD_ROUTE"
            failed_id = self.local.node_id
        except TimeoutError:
            reason, failed_id = "TIMEOUT", self.local.node_id
        except asyncio.CancelledError:
            if circuit is not None and self.circuits.get(tunnel_id) is circuit:
                self._finish(circuit, "HOP_FAILED", source=link)
            raise
        self.events.tunnel(
            "tunnel_build_failed", tunnel_id, reason=reason, failed_id=failed_id.hex()
        )
        return BUILD_FAIL, {
            "tunnel_id": tunnel_id,
            "reason": reason,
            "failed_id": failed_id,
        }

    def _activate(self, circuit: Circuit) -> None:
        if circuit.state is not State.BUILDING or self._closing:
            raise ProtocolError("STALE", "tunnel closed during build")
        if _now_ms() >= circuit.expires_at:
            raise ProtocolError("STALE", "tunnel expired during build")
        neighbors = [
            link for link in (circuit.previous, circuit.following) if link is not None
        ]
        for link in neighbors:
            circuit.queues[link] = FragmentQueue()
            circuit.offsets[link] = 0
        if len(neighbors) == 1:
            link = neighbors[0]
            circuit.stream = TunnelStream(
                circuit.queues[link],
                lambda offset, data: self._send_data(circuit, link, offset, data),
                lambda: self._finish(circuit, "NORMAL"),
                failed=lambda: self._finish(circuit, "HOP_FAILED"),
            )
        else:
            for source, target in (
                (circuit.previous, circuit.following),
                (circuit.following, circuit.previous),
            ):
                circuit.tasks.append(
                    asyncio.create_task(self._forward(circuit, source, target))
                )
        self._state(circuit, state=State.ACTIVE, reason="path_confirmed")
        circuit.ready.set()
        circuit.tasks.append(asyncio.create_task(self._expire(circuit)))
        if circuit.index == 0:
            circuit.tasks.append(asyncio.create_task(self._heartbeat(circuit)))
        elif circuit.following is None and self.on_destination is not None:
            self.on_destination(circuit)

    async def _handle(
        self, link: HopLink, kind: MessageType, body: dict
    ) -> Reply | None:
        if kind == BUILD:
            return await self._join(link, body)
        circuit = self.links.get(link)
        if circuit is None or circuit.tunnel_id != body["tunnel_id"]:
            raise ProtocolError("BAD_PEER", "frame from unbound tunnel neighbor")
        if kind == CLOSE:
            if circuit.state in (State.BUILDING, State.ACTIVE):
                reason = (
                    "HOP_FAILED" if body["reason"] == "SHUTDOWN" else body["reason"]
                )
                self._finish(circuit, reason, source=link)
            return None
        if (
            circuit.state is State.BUILDING
            and link is circuit.following
            and link.build_replied
        ):
            await circuit.ready.wait()
        if circuit.state is not State.ACTIVE:
            raise ProtocolError("BAD_FRAME", "tunnel is not active")
        if _now_ms() >= circuit.expires_at:
            self._finish(circuit, "EXPIRED")
            raise ProtocolError("STALE", "tunnel expired")
        if kind == DATA:
            offset, data = body["offset"], body["data"]
            if offset != circuit.offsets[link]:
                raise ProtocolError("BAD_FRAME", "unexpected tunnel data offset")
            async with asyncio.timeout(self.hop_timeout_s):
                await circuit.queues[link].put(offset, data)
            if circuit.state is not State.ACTIVE:
                raise ProtocolError("BAD_FRAME", "tunnel closed during enqueue")
            circuit.offsets[link] = offset + len(data)
            if (
                circuit.previous is not None
                and circuit.following is not None
                and self.observe_relay is not None
            ):
                self.observe_relay(circuit.tunnel_id, link.peer_id, data)
            self.events.tunnel(
                "tunnel_data",
                circuit.tunnel_id,
                index=circuit.index,
                direction="received",
                peer_id=link.peer_id.hex(),
                offset=offset,
                size=len(data),
            )
            return ACK, {
                "tunnel_id": circuit.tunnel_id,
                "next_offset": offset + len(data),
            }
        if kind != PROBE or link is not circuit.previous:
            raise ProtocolError("BAD_PEER", "probe came from wrong tunnel neighbor")
        if circuit.following is not None:
            try:
                await circuit.following.request(
                    PROBE, body, timeout_s=self.config.heartbeat_s
                )
            except TimeoutError:
                return None
        return PROBE_OK, body

    async def _send_data(
        self, circuit: Circuit, link: HopLink, offset: int, data: bytes
    ) -> None:
        try:
            if link is circuit.previous:
                async with asyncio.timeout(self.config.build_timeout_s):
                    await link.build_sent.wait()
            if circuit.state is not State.ACTIVE:
                raise ConnectionError("tunnel closed")
            await link.request(
                DATA, {"tunnel_id": circuit.tunnel_id, "offset": offset, "data": data}
            )
            self.events.tunnel(
                "tunnel_data",
                circuit.tunnel_id,
                index=circuit.index,
                direction="forwarded",
                peer_id=link.peer_id.hex(),
                offset=offset,
                size=len(data),
            )
        except OSError:
            self._finish(circuit, "HOP_FAILED")
            raise

    async def _forward(
        self, circuit: Circuit, source: HopLink, target: HopLink
    ) -> None:
        with suppress(OSError):
            while (item := await circuit.queues[source].get()) is not None:
                await self._send_data(circuit, target, *item)

    async def _heartbeat(self, circuit: Circuit) -> None:
        missed = 0
        while circuit.state is State.ACTIVE:
            await asyncio.sleep(self.config.heartbeat_s)
            try:
                await circuit.following.request(
                    PROBE,
                    {"tunnel_id": circuit.tunnel_id},
                    timeout_s=self.config.heartbeat_s,
                )
            except TimeoutError:
                missed += 1
                self.events.tunnel(
                    "tunnel_probe_missed", circuit.tunnel_id, missed=missed
                )
                if missed >= self.config.missed_heartbeats:
                    self._finish(circuit, "TIMEOUT")
                    return
            except OSError:
                self._finish(circuit, "HOP_FAILED")
                return
            else:
                missed = 0
                self.events.tunnel("tunnel_probe_ok", circuit.tunnel_id)

    async def _expire(self, circuit: Circuit) -> None:
        await asyncio.sleep(max(0, (circuit.expires_at - _now_ms()) / 1000))
        self._finish(circuit, "EXPIRED")

    def _lost(self, link: HopLink) -> None:
        circuit = self.links.get(link)
        if circuit is not None:
            self._finish(circuit, "HOP_FAILED", source=link)

    def _finish(
        self, circuit: Circuit, reason: str, *, source: HopLink | None = None
    ) -> None:
        if circuit.state in (State.CLOSING, State.DEAD):
            return
        abnormal = reason not in ("NORMAL", "SHUTDOWN")
        recover = abnormal and circuit.index == 0 and circuit.state is State.ACTIVE
        if recover:
            circuit.replacement = asyncio.get_running_loop().create_future()
        if abnormal and circuit.state is State.ACTIVE:
            self._state(circuit, state=State.DEGRADED, reason=reason)
        self._state(circuit, state=State.CLOSING, reason=reason)
        for queue in circuit.queues.values():
            queue.close()
        if circuit.stream is not None:
            circuit.stream.discard(failed=abnormal)
        circuit.ready.set()
        task = asyncio.create_task(self._dispose(circuit, reason, source, recover))
        self._cleanup.add(task)
        task.add_done_callback(self._cleanup.discard)

    async def _dispose(
        self, circuit: Circuit, reason: str, source: HopLink | None, recover: bool
    ) -> None:
        for task in circuit.tasks:
            task.cancel()
        await asyncio.gather(*circuit.tasks, return_exceptions=True)
        if circuit.e2e_connection is not None:
            await circuit.e2e_connection.close("tunnel_closed")
            circuit.e2e_connection = None
        links = [
            link for link in (circuit.previous, circuit.following) if link is not None
        ]
        await asyncio.gather(
            *(
                link.notify_close(circuit.tunnel_id, reason)
                for link in links
                if link is not source
            ),
            return_exceptions=True,
        )
        await asyncio.gather(*(link.close() for link in links), return_exceptions=True)
        for link in links:
            self.links.pop(link, None)
        circuit.previous = circuit.following = None
        circuit.queues.clear()
        circuit.offsets.clear()
        circuit.tasks.clear()
        circuit.stream = None
        self._state(circuit, state=State.DEAD, reason=reason)
        self._retired.append(circuit.tunnel_id)
        self.circuits.pop(circuit.tunnel_id, None)
        circuit.dead.set()
        if recover and not self._closing:
            task = asyncio.create_task(self._resolve_replacement(circuit))
            self._recoveries.add(task)

            def finished(task: asyncio.Task) -> None:
                self._recoveries.discard(task)
                if not circuit.replacement.done():
                    circuit.replacement.set_result(None)

            task.add_done_callback(finished)
        elif recover:
            circuit.replacement.set_result(None)

    async def _resolve_replacement(self, old: Circuit) -> None:
        replacement = None
        try:
            replacement = await self._recover(old)
        finally:
            if not old.replacement.done():
                old.replacement.set_result(replacement)

    def fail(self, circuit: Circuit) -> None:
        self._finish(circuit, "HOP_FAILED")

    async def recover(self, old: Circuit) -> Circuit:
        self._finish(old, "HOP_FAILED")
        if old.replacement is not None:
            replacement = await asyncio.shield(old.replacement)
            if replacement is None:
                raise RouteUnavailable("tunnel_rebuild_failed")
            return replacement
        await old.dead.wait()
        return await self.build(old.route.ids[-1])

    async def _recover(self, old: Circuit) -> Circuit | None:
        try:
            async with asyncio.timeout(4 * self.config.build_timeout_s), self._building:
                if self._closing:
                    return None
                for circuit in self.circuits.values():
                    if circuit.index == 0 and circuit.state is State.ACTIVE:
                        return (
                            circuit
                            if circuit.route.ids[-1] == old.route.ids[-1]
                            else None
                        )
                loop = asyncio.get_running_loop()
                relays = old.route.contacts[1:-1]
                availability = await asyncio.gather(
                    *(self.probe(relay) for relay in relays)
                )
                for relay, alive in zip(relays, availability, strict=True):
                    if not alive:
                        self._failed_until[relay.node_id] = loop.time() + 30
                for attempt in range(1, 4):
                    try:
                        replacement = await self._build(
                            old.route.ids[-1], old.route.ids
                        )
                    except (OSError, ProtocolError) as exc:
                        if (
                            isinstance(exc, BuildFailed)
                            and exc.failed_id != old.route.ids[-1]
                        ):
                            self._failed_until[exc.failed_id] = loop.time() + 30
                        self.events.tunnel(
                            "tunnel_rebuild_retry",
                            old.tunnel_id,
                            attempt=attempt,
                            reason=str(exc),
                        )
                    else:
                        self.events.tunnel(
                            "tunnel_rebuilt",
                            old.tunnel_id,
                            replacement_id=replacement.tunnel_id.hex(),
                        )
                        return replacement
        except TimeoutError:
            self.events.tunnel(
                "tunnel_rebuild_failed", old.tunnel_id, reason="deadline"
            )
        else:
            self.events.tunnel(
                "tunnel_rebuild_failed", old.tunnel_id, reason="attempts_exhausted"
            )
        return None

    async def close_tunnel(self, tunnel_id: bytes) -> None:
        circuit = self.circuits.get(tunnel_id)
        if circuit is not None:
            self._finish(circuit, "NORMAL")
            await circuit.dead.wait()

    async def close(self) -> None:
        self._closing = True
        recoveries = tuple(self._recoveries)
        for task in recoveries:
            task.cancel()
        await asyncio.gather(*recoveries, return_exceptions=True)
        for circuit in tuple(self.circuits.values()):
            self._finish(circuit, "SHUTDOWN")
        await asyncio.gather(*self._cleanup)
        # A dial or lookup started by a facade caller may still be unwinding.
        async with self._building:
            pass
