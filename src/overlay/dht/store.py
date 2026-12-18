"""Durable record validation, replica placement and iterative reads."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import sqlite3

from ..config import ALPHA, REPLICATION_FACTOR
from ..metrics import Events
from ..protocol.codec import decode_payload
from ..protocol.frame import MessageType, ProtocolError
from ..protocol.rpc import RemoteRpcError, RpcError
from .lookup import Query, lookup_node
from .records import MAX_SEQUENCE, validate_record
from .routing import Contact, RoutingTable, nearest


def _uint64(value: int) -> bytes:
    # SQLite INTEGER is signed. Fixed-width BLOBs retain unsigned order.
    return value.to_bytes(8, "big")


class RecordStore:
    def __init__(self, path: Path, now_ms: Callable[[], int]) -> None:
        self.now_ms = now_ms
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS versions (
                key BLOB PRIMARY KEY, sequence BLOB NOT NULL, digest BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bodies (
                key BLOB PRIMARY KEY, payload BLOB NOT NULL, expires BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS bodies_expires ON bodies(expires);
            CREATE TABLE IF NOT EXISTS owner_sequences (
                key BLOB PRIMARY KEY, sequence BLOB NOT NULL
            );
        """)

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def _transaction(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield

    def _version(self, key: bytes):
        return self.db.execute(
            "SELECT sequence, digest FROM versions WHERE key = ?", (key,)
        ).fetchone()

    @staticmethod
    def _compare(previous, sequence: bytes, digest: bytes) -> bool:
        if previous is None or sequence > previous[0]:
            return False
        if sequence < previous[0]:
            raise ProtocolError("STALE", "record version rolled back")
        if digest != previous[1]:
            raise ProtocolError("CONFLICT", "different record with the same version")
        return True

    def inspect(self, key: bytes, record: dict) -> bytes:
        payload = validate_record(key, record, self.now_ms())
        self._compare(
            self._version(key),
            _uint64(record["sequence_number"]),
            sha256(payload).digest(),
        )
        return payload

    def accept(self, key: bytes, record: dict, *, keep_body: bool = True) -> str:
        with self._transaction():
            payload = validate_record(key, record, self.now_ms())
            sequence = _uint64(record["sequence_number"])
            digest = sha256(payload).digest()
            duplicate = self._compare(self._version(key), sequence, digest)
            if not duplicate:
                self.db.execute(
                    "INSERT OR REPLACE INTO versions VALUES (?, ?, ?)",
                    (key, sequence, digest),
                )
                self.db.execute("DELETE FROM bodies WHERE key = ?", (key,))
            if keep_body:
                self.db.execute(
                    "INSERT OR REPLACE INTO bodies VALUES (?, ?, ?)",
                    (key, payload, _uint64(record["expires_at"])),
                )
        return "duplicate" if duplicate else "stored"

    def read(self, key: bytes) -> dict | None:
        row = self.db.execute(
            "SELECT payload FROM bodies WHERE key = ? AND expires > ?",
            (key, _uint64(self.now_ms())),
        ).fetchone()
        if row is None:
            return None
        record = decode_payload(row[0])
        payload = validate_record(key, record, self.now_ms())
        if not self._compare(
            self._version(key),
            _uint64(record["sequence_number"]),
            sha256(payload).digest(),
        ):
            raise ProtocolError(
                "CONFLICT", "stored record has no matching version metadata"
            )
        return record

    def cleanup(self) -> int:
        with self.db:
            return self.db.execute(
                "DELETE FROM bodies WHERE expires <= ?", (_uint64(self.now_ms()),)
            ).rowcount

    def reserve_sequence(self, key: bytes) -> int:
        with self._transaction():
            row = self.db.execute(
                "SELECT sequence FROM owner_sequences WHERE key = ?", (key,)
            ).fetchone()
            observed = self._version(key)
            previous = max(
                int.from_bytes(item[0], "big")
                for item in (row or (b"",), observed or (b"",))
            )
            if previous == MAX_SEQUENCE:
                raise ProtocolError("LIMIT", "owner sequence exhausted")
            sequence = previous + 1
            self.db.execute(
                "INSERT OR REPLACE INTO owner_sequences VALUES (?, ?)",
                (key, _uint64(sequence)),
            )
        return sequence


@dataclass(frozen=True, slots=True)
class ReplicaAttempt:
    node_id: bytes
    outcome: str
    selected: bool


@dataclass(frozen=True, slots=True)
class ReplicationResult:
    attempts: tuple[ReplicaAttempt, ...]

    @property
    def acknowledgements(self) -> tuple[bytes, ...]:
        return tuple(
            attempt.node_id
            for attempt in self.attempts
            if attempt.outcome in ("stored", "duplicate")
        )

    @property
    def success(self) -> bool:
        return len(self.acknowledgements) >= 2

    def as_json(self) -> dict:
        return {
            "success": self.success,
            "acknowledgements": [node_id.hex() for node_id in self.acknowledgements],
            "attempts": [
                {
                    "node_id": attempt.node_id.hex(),
                    "outcome": attempt.outcome,
                    "selected": attempt.selected,
                }
                for attempt in self.attempts
            ],
        }


class RecordService:
    def __init__(
        self,
        local: Contact,
        routing: RoutingTable,
        store: RecordStore,
        events: Events,
        discover: Query,
        rpc: Callable[[Contact, MessageType, dict], Awaitable[dict]],
        *,
        timeout_s: float,
        alpha: int = ALPHA,
        replication_factor: int = REPLICATION_FACTOR,
    ) -> None:
        self.local = local
        self.routing = routing
        self.store = store
        self.events = events
        self.discover = discover
        self.rpc = rpc
        self.timeout_s = timeout_s
        self.alpha = alpha
        self.replication_factor = replication_factor

    def receive_store(self, key: bytes, record: dict) -> str:
        try:
            status = self.store.accept(key, record)
        except ProtocolError as exc:
            self.events.record("record_rejected", key, reason=exc.code)
            raise
        self.events.record(
            "record_stored",
            key,
            sequence_number=record["sequence_number"],
            outcome=status,
        )
        return status

    async def put(self, key: bytes, record: dict, ttl: int) -> ReplicationResult:
        self.store.inspect(key, record)
        if (
            type(ttl) is not int
            or ttl * 1000 != record["expires_at"] - record["issued_at"]
        ):
            raise ProtocolError(
                "BAD_SCHEMA", "TTL differs from signed validity interval"
            )
        discovery = await lookup_node(
            key,
            self.routing,
            self.discover,
            self.events,
            timeout_s=self.timeout_s,
            operation="replicas",
            alpha=self.alpha,
        )
        candidates = {
            peer.node_id: peer for peer in self.routing.closest(key, limit=None)
        }
        candidates.update(
            {peer.node_id: peer for peer in discovery.available_candidates}
        )
        candidates[self.local.node_id] = self.local
        attempts = []
        selected = 0
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout_s
        for peer in nearest(candidates.values(), key, limit=None):
            if selected == self.replication_factor:
                break
            if peer.node_id in discovery.failed_ids:
                attempts.append(ReplicaAttempt(peer.node_id, "discovery_failed", False))
                continue
            try:
                if peer == self.local:
                    outcome = self.receive_store(key, record)
                else:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        attempts.append(
                            ReplicaAttempt(peer.node_id, "placement_deadline", False)
                        )
                        break
                    async with asyncio.timeout(remaining):
                        response = await self.rpc(
                            peer,
                            MessageType.STORE_REQUEST,
                            {"key": key, "record": record},
                        )
                    outcome = response["status"]
            except TimeoutError:
                attempts.append(
                    ReplicaAttempt(peer.node_id, "placement_deadline", False)
                )
                break
            except RemoteRpcError as exc:
                outcome = str(exc)
            except ProtocolError as exc:
                outcome = exc.code
            except RpcError as exc:
                attempts.append(ReplicaAttempt(peer.node_id, str(exc), False))
                continue
            attempts.append(ReplicaAttempt(peer.node_id, outcome, True))
            selected += 1
        result = ReplicationResult(tuple(attempts))
        self.events.record(
            "record_replicated",
            key,
            sequence_number=record["sequence_number"],
            replication_factor=self.replication_factor,
            **result.as_json(),
        )
        return result

    async def get(self, key: bytes) -> dict | None:
        local = self._read_local(key)
        replicas: dict[str, dict] = {}

        async def find_value(peer: Contact, target: bytes) -> list[Contact]:
            reply = await self.rpc(
                peer, MessageType.FIND_VALUE_REQUEST, {"key": target}
            )
            if "record" not in reply:
                return [Contact.from_wire(contact) for contact in reply["contacts"]]
            record = reply["record"]
            try:
                self.store.inspect(target, record)
            except ProtocolError as exc:
                self.events.record(
                    "record_rejected",
                    target,
                    peer_id=peer.node_id.hex(),
                    reason=exc.code,
                )
                raise RpcError(exc.code) from exc
            replicas[peer.node_id.hex()] = record
            return []

        search = await lookup_node(
            key,
            self.routing,
            find_value,
            self.events,
            timeout_s=self.timeout_s,
            operation="find_value",
            alpha=self.alpha,
        )
        values = list(replicas.values())
        if local is not None:
            values.append(local)
        found = self._pick(key, values)
        self.events.record(
            "record_lookup",
            key,
            lookup_id=search.lookup_id,
            rpc_count=search.rpc_count,
            outcome="found" if found else "missing",
            sequence_number=found["sequence_number"] if found else None,
            local_match=local is not None and local == found,
            replica_ids=[peer for peer, record in replicas.items() if record == found],
        )
        return found

    def _read_local(self, key: bytes) -> dict | None:
        try:
            return self.store.read(key)
        except ProtocolError as exc:
            self.events.record("record_rejected", key, reason=exc.code)
            return None

    def find_local(self, key: bytes) -> dict:
        record = self._read_local(key)
        if record is not None:
            return {"key": key, "record": record}
        return {
            "key": key,
            "contacts": [
                contact.wire()
                for contact in self.routing.closest(key, limit=self.routing.bucket_size)
            ],
        }

    def _pick(self, key: bytes, values: list[dict]) -> dict | None:
        versions = {}
        for record in values:
            try:
                payload = self.store.inspect(key, record)
            except ProtocolError:
                continue
            versions.setdefault(record["sequence_number"], {})[payload] = record
        if not versions:
            return None
        newest = versions[max(versions)]
        if len(newest) > 1:
            self.events.record("record_rejected", key, reason="CONFLICT")
            raise ProtocolError(
                "CONFLICT", "lookup found different records with the same version"
            )
        record = next(iter(newest.values()))
        self.store.accept(key, record, keep_body=False)
        return record
