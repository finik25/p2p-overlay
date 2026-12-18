"""Initial PING and self-lookup for one node."""

from collections.abc import Awaitable, Callable

from ..config import Seed
from ..metrics import Events
from ..protocol.rpc import RpcError
from .lookup import LookupResult
from .routing import Contact, RoutingTable


async def join(
    peers: tuple[Seed, ...],
    routing: RoutingTable,
    ping: Callable[[Seed], Awaitable[Contact]],
    lookup: Callable[[bytes], Awaitable[LookupResult]],
    events: Events,
) -> LookupResult | None:
    confirmed = []
    for peer in peers:
        events.emit("bootstrap_attempt", peer_id=peer.node_id.hex(), port=peer.port)
        try:
            if peer.node_id == routing.local_id:
                raise RpcError("self_contact")
            contact = await ping(peer)
            if await routing.observe(contact, confirmed=True):
                confirmed.append(peer.node_id.hex())
        except RpcError as exc:
            events.emit(
                "bootstrap_rejected", peer_id=peer.node_id.hex(), reason=str(exc)
            )

    if peers and not confirmed:
        raise RpcError("bootstrap_no_reachable_seed")
    result = await lookup(routing.local_id) if peers else None
    events.emit(
        "bootstrap_completed",
        seed_ids=confirmed,
        contact_count=routing.snapshot()["contact_count"],
        self_lookup_id=result.lookup_id if result else None,
    )
    return result
