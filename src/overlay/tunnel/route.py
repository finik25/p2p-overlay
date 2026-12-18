"""Route validation and selection using verified DHT contacts."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from secrets import SystemRandom, token_bytes

from ..config import TunnelConfig
from ..dht.lookup import LookupResult
from ..dht.routing import Contact, RoutingTable, id_number
from ..metrics import Events
from ..protocol.frame import MAX_TUNNEL_HOPS, ProtocolError


class RouteUnavailable(OSError):
    pass


@dataclass(frozen=True, slots=True)
class Route:
    contacts: tuple[Contact, ...]
    max_hops: int

    def __post_init__(self) -> None:
        if (
            type(self.max_hops) is not int
            or not 4 <= len(self.contacts) - 1 <= self.max_hops <= MAX_TUNNEL_HOPS
        ):
            raise ProtocolError("BAD_SCHEMA", "invalid tunnel hop count")
        if len(set(self.ids)) != len(self.contacts):
            raise ProtocolError("BAD_SCHEMA", "repeated tunnel node")

    @property
    def ids(self) -> tuple[bytes, ...]:
        return tuple(contact.node_id for contact in self.contacts)

    def verify_position(self, local: Contact, index: int, peer_id: bytes) -> None:
        if (
            not 1 <= index < len(self.contacts)
            or self.contacts[index] != local
            or self.ids[index - 1] != peer_id
        ):
            raise ProtocolError("BAD_PEER", "invalid tunnel predecessor or position")

    def as_json(self) -> list[str]:
        return [node_id.hex() for node_id in self.ids]


class RouteSelector:
    def __init__(
        self,
        config: TunnelConfig,
        local: Contact,
        table: RoutingTable,
        lookup: Callable[[bytes], Awaitable[LookupResult]],
        events: Events,
    ) -> None:
        self.config = config
        self.local = local
        self.table = table
        self.lookup = lookup
        self.events = events
        self.random = SystemRandom()

    async def select(
        self,
        destination: bytes,
        excluded: set[bytes],
        previous: tuple[bytes, ...] = (),
    ) -> Route:
        id_number(destination)
        if destination == self.local.node_id:
            raise RouteUnavailable("destination_is_local")
        lookup = await self.lookup(destination)
        if not lookup.found:
            self.events.emit(
                "route_candidate_rejected",
                peer_id=destination.hex(),
                reason="destination_unavailable",
            )
            raise RouteUnavailable("destination_unavailable")
        target = lookup.closest[0]
        self.events.emit(
            "route_selection",
            destination_id=destination.hex(),
            relay_count=self.config.relay_count,
            max_hops=self.config.max_hops,
            criterion="random_verified_distinct",
        )
        candidates: dict[bytes, Contact] = {}

        def add(peers: list[Contact] | tuple[Contact, ...]) -> None:
            for peer in peers:
                if peer.node_id in (destination, self.local.node_id):
                    reason = "endpoint"
                elif peer.node_id in excluded:
                    reason = "recent_failure"
                elif peer.node_id in candidates:
                    continue
                else:
                    candidates[peer.node_id] = peer
                    continue
                self.events.emit(
                    "route_candidate_rejected",
                    peer_id=peer.node_id.hex(),
                    reason=reason,
                )

        add(lookup.closest)
        add(self.table.closest(destination, limit=None))
        for _ in range(self.config.relay_count):
            if len(candidates) >= self.config.relay_count:
                break
            extra = await self.lookup(token_bytes(32))
            add(extra.closest)
            add(self.table.closest(destination, limit=None))
        if len(candidates) < self.config.relay_count:
            raise RouteUnavailable("insufficient_verified_relays")
        relays = self.random.sample(list(candidates.values()), self.config.relay_count)
        route = Route((self.local, *relays, target), self.config.max_hops)
        if route.ids == previous:
            self.events.emit(
                "route_candidate_rejected",
                route=route.as_json(),
                reason="previous_route",
            )
            relays[0], relays[1] = relays[1], relays[0]
            route = Route((self.local, *relays, target), self.config.max_hops)
        self.events.emit(
            "route_selected", route=route.as_json(), candidate_count=len(candidates)
        )
        return route
