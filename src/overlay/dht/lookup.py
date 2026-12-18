"""Iterative FIND_NODE, driven solely by a local table and RPC replies."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import uuid4

from ..config import ALPHA
from ..metrics import Events
from ..protocol.rpc import RpcError
from .routing import Contact, RoutingTable, id_number, xor_distance


Query = Callable[[Contact, bytes], Awaitable[list[Contact]]]


@dataclass(frozen=True, slots=True)
class LookupResult:
    lookup_id: str
    initiator_id: bytes
    target_id: bytes
    target_known_before: bool
    closest: tuple[Contact, ...]
    status: str
    rpc_count: int
    iterations: tuple[dict, ...]
    elapsed_ms: float
    available_candidates: tuple[Contact, ...]
    failed_ids: frozenset[bytes]

    @property
    def found(self) -> bool:
        return bool(self.closest) and self.closest[0].node_id == self.target_id

    def as_json(self) -> dict:
        return {
            "lookup_id": self.lookup_id,
            "initiator_id": self.initiator_id.hex(),
            "target_id": self.target_id.hex(),
            "target_known_before": self.target_known_before,
            "closest": [peer.as_json() for peer in self.closest],
            "found": self.found,
            "status": self.status,
            "rpc_count": self.rpc_count,
            "iteration_count": len(self.iterations),
            "iterations": list(self.iterations),
            "timeouts": [
                attempt["peer_id"]
                for iteration in self.iterations
                for attempt in iteration["attempts"]
                if attempt["outcome"] == "timeout"
            ],
            "elapsed_ms": self.elapsed_ms,
        }


async def _query(
    query: Query, peer: Contact, target: bytes
) -> tuple[list[Contact], str]:
    try:
        return await query(peer, target), "ok"
    except (TimeoutError, RpcError) as exc:
        reason = str(exc)
        return [], "timeout" if isinstance(exc, TimeoutError) or reason.endswith(
            "_timeout"
        ) else reason


async def lookup_node(
    target: bytes,
    routing: RoutingTable,
    query: Query,
    events: Events,
    *,
    timeout_s: float,
    operation: str = "find_node",
    alpha: int = ALPHA,
) -> LookupResult:
    id_number(target)
    loop = asyncio.get_running_loop()
    started = loop.time()
    deadline = started + timeout_s
    lookup_id = uuid4().hex
    initial = routing.closest(target, limit=None)
    target_known_before = routing.contains(target)
    candidates = {peer.node_id: peer for peer in initial}
    new = set(candidates)
    queried: set[bytes] = set()
    reachable: set[bytes] = set()
    failed: set[bytes] = set()
    learned_from: dict[bytes, bytes] = {}
    trace = []
    status = "exhausted"
    context = {
        "lookup_id": lookup_id,
        "initiator_id": routing.local_id.hex(),
        "target_id": target.hex(),
        "operation": operation,
    }
    events.emit(
        "lookup_started",
        **context,
        target_known_before=target_known_before,
        initial_ids=[peer.node_id.hex() for peer in initial],
        alpha=alpha,
        k=routing.bucket_size,
    )
    while new:
        remaining = deadline - loop.time()
        if remaining <= 0:
            status = "deadline"
            break
        closest = sorted(
            candidates.keys() - failed,
            key=lambda node_id: xor_distance(node_id, target),
        )
        batch = [
            node_id for node_id in closest[: routing.bucket_size] if node_id in new
        ][:alpha]
        if not batch:
            break

        new.difference_update(batch)
        queried.update(batch)
        tasks = [
            asyncio.create_task(_query(query, candidates[node_id], target))
            for node_id in batch
        ]
        try:
            done, outstanding = await asyncio.wait(tasks, timeout=remaining)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        attempts = []
        for node_id, task in zip(batch, tasks, strict=True):
            referrals, outcome = task.result() if task in done else ([], "timeout")
            if outcome == "ok":
                reachable.add(node_id)
                for peer in referrals:
                    if (
                        peer.node_id != routing.local_id
                        and peer.node_id not in candidates
                    ):
                        candidates[peer.node_id] = peer
                        learned_from[peer.node_id] = node_id
                        new.add(peer.node_id)
            else:
                failed.add(node_id)
            attempts.append(
                {
                    "peer_id": node_id.hex(),
                    "outcome": outcome,
                    "discovered_via": learned_from[node_id].hex()
                    if node_id in learned_from
                    else None,
                    "referrals": [peer.node_id.hex() for peer in referrals],
                }
            )
        iteration = {"number": len(trace) + 1, "attempts": attempts}
        trace.append(iteration)
        events.emit("lookup_iteration", **context, **iteration)
        if operation == "find_node" and target in reachable:
            status = "found"
            break
        if outstanding:
            status = "deadline"
            break

    closest_reachable = sorted(
        reachable, key=lambda node_id: xor_distance(node_id, target)
    )[: routing.bucket_size]
    result = LookupResult(
        lookup_id,
        routing.local_id,
        target,
        target_known_before,
        tuple(candidates[key] for key in closest_reachable),
        status,
        len(queried),
        tuple(trace),
        (loop.time() - started) * 1000,
        tuple(candidates[key] for key in candidates.keys() - failed),
        frozenset(failed),
    )
    events.emit("lookup_finished", operation=operation, **result.as_json())
    return result
