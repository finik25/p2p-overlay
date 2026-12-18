"""Verified contacts in 256 independent XOR buckets."""

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from time import time_ns

from ..config import K_BUCKET_SIZE, NODE_ID_BITS
from ..metrics import Events
from ..protocol.schemas import validate_contact
from ..security.identity import NODE_ID_BYTES


def id_number(node_id: bytes) -> int:
    if type(node_id) is not bytes or len(node_id) != NODE_ID_BYTES:
        raise ValueError("expected a 256-bit NodeID")
    return int.from_bytes(node_id, "big")


def xor_distance(left: bytes, right: bytes) -> int:
    return id_number(left) ^ id_number(right)


def bucket_index(local_id: bytes, peer_id: bytes) -> int:
    distance = xor_distance(local_id, peer_id)
    if not distance:
        raise ValueError("the local node has no bucket")
    return distance.bit_length() - 1


@dataclass(frozen=True, slots=True)
class Contact:
    node_id: bytes
    identity_public_key: bytes
    host: str
    port: int

    @classmethod
    def from_wire(cls, value: dict) -> "Contact":
        validate_contact(value)
        return cls(
            value["node_id"], value["identity_public_key"], value["host"], value["port"]
        )

    def wire(self) -> dict:
        return {
            "node_id": self.node_id,
            "identity_algorithm": "Ed25519",
            "identity_public_key": self.identity_public_key,
            "host": self.host,
            "port": self.port,
        }

    def as_json(self) -> dict:
        return {
            **self.wire(),
            "node_id": self.node_id.hex(),
            "identity_public_key": self.identity_public_key.hex(),
        }


@dataclass(frozen=True, slots=True)
class Observation:
    contact: Contact
    last_seen_ms: int
    last_verified_ms: int

    def as_json(self) -> dict:
        return {
            **self.contact.as_json(),
            "last_seen_ms": self.last_seen_ms,
            "last_verified_ms": self.last_verified_ms,
        }


def nearest(
    contacts: Iterable[Contact], target: bytes, limit: int | None
) -> list[Contact]:
    target_number = id_number(target)
    return sorted(contacts, key=lambda peer: id_number(peer.node_id) ^ target_number)[
        :limit
    ]


class RoutingTable:
    def __init__(
        self,
        local_id: bytes,
        probe: Callable[[Contact], Awaitable[bool]],
        events: Events,
        *,
        bucket_size: int = K_BUCKET_SIZE,
    ) -> None:
        id_number(local_id)
        self.local_id = local_id
        self.probe = probe
        self.events = events
        self.bucket_size = bucket_size
        self._buckets: list[list[Observation]] = [[] for _ in range(NODE_ID_BITS)]
        self._locks = [asyncio.Lock() for _ in self._buckets]

    async def observe(self, contact: Contact, *, confirmed: bool = False) -> bool:
        """Observe a direct peer. A referral alone never calls this method."""
        validate_contact(contact.wire())
        if contact.node_id == self.local_id:
            return False
        index = bucket_index(self.local_id, contact.node_id)
        async with self._locks[index]:
            bucket = self._buckets[index]
            entry = next(
                (entry for entry in bucket if entry.contact.node_id == contact.node_id),
                None,
            )
            if (
                entry is not None
                and entry.contact.identity_public_key != contact.identity_public_key
            ):
                self._log(index, contact, "rejected", "identity_conflict")
                return False
            changed_address = entry is not None and entry.contact != contact
            verified = confirmed
            if changed_address or (entry is None and not confirmed):
                if not await self.probe(contact):
                    self._log(index, contact, "rejected", "unconfirmed_address")
                    return False
                verified = True

            if entry is None and len(bucket) == self.bucket_size:
                head = bucket[0]
                self._log(index, head.contact, "probe", "full_bucket")
                # The lock covers both the probe and the final mutation. Reads
                # see the old bucket until the probe has completed.
                if await self.probe(head.contact):
                    self._touch(bucket, head.contact, entry=head, verified=True)
                    self._log(index, head.contact, "retained", "lru_alive")
                    self._log(index, contact, "rejected", "full_bucket")
                    return False
                bucket.pop(0)
                self._log(index, head.contact, "evicted", "lru_unavailable")

            self._touch(bucket, contact, entry=entry, verified=verified)
            self._log(
                index,
                contact,
                "updated" if entry else "added",
                "verified" if verified else "seen",
            )
            return True

    @staticmethod
    def _touch(
        bucket: list[Observation],
        contact: Contact,
        *,
        entry: Observation | None,
        verified: bool,
    ) -> None:
        now = time_ns() // 1_000_000
        if entry is not None:
            bucket.remove(entry)
        last_verified = now if verified or entry is None else entry.last_verified_ms
        bucket.append(Observation(contact, now, last_verified))

    def _log(self, index: int, contact: Contact, action: str, reason: str) -> None:
        self.events.emit(
            "bucket_contact",
            bucket=index,
            peer_id=contact.node_id.hex(),
            action=action,
            reason=reason,
        )

    def closest(
        self,
        target: bytes,
        *,
        exclude: bytes | None = None,
        limit: int | None = K_BUCKET_SIZE,
    ) -> list[Contact]:
        return nearest(
            (
                entry.contact
                for bucket in self._buckets
                for entry in bucket
                if entry.contact.node_id != exclude
            ),
            target,
            limit,
        )

    def contains(self, node_id: bytes) -> bool:
        if node_id == self.local_id:
            return False
        index = bucket_index(self.local_id, node_id)
        return any(entry.contact.node_id == node_id for entry in self._buckets[index])

    def verified_buckets(self) -> dict[int, int]:
        return {
            index: max(entry.last_verified_ms for entry in bucket)
            for index, bucket in enumerate(self._buckets)
            if bucket
        }

    def snapshot(self) -> dict:
        return {
            "node_id": self.local_id.hex(),
            "contact_count": sum(map(len, self._buckets)),
            "buckets": [
                {"index": index, "contacts": [entry.as_json() for entry in bucket]}
                for index, bucket in enumerate(self._buckets)
            ],
        }
