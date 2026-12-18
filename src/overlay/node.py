"""Compose the transport and DHT services of one local node."""

import asyncio
from collections.abc import Callable
from contextlib import suppress
from dataclasses import asdict
import json
from time import monotonic_ns, time_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from pathlib import Path

from .app.files import Files
from .app.history import MessageHistory
from .app.messages import Messages
from .config import NodeConfig, Seed
from .dht.bootstrap import join
from .dht.lookup import LookupResult, lookup_node
from .dht.maintenance import Maintenance
from .dht.routing import Contact, RoutingTable, id_number
from .dht.store import RecordService, RecordStore, ReplicationResult
from .metrics import Events, RelayMarker
from .protocol.frame import MessageType
from .protocol.rpc import RESPONSES, Dispatcher, RpcClient, RpcError
from .protocol.schemas import (
    BUILD,
    FIND_NODE_REQUEST,
    FIND_VALUE_REQUEST,
    PING,
    STORE_REQUEST,
    TUNNEL_TYPES,
)
from .security.certificates import Admission, admission_path, prepare_certificate
from .security.identity import (
    identity_key_path,
    load_identity,
    node_id_from_public_key,
    write_identity_file,
)
from .security.tls import HandshakeError, TLSCredentials
from .transport.tcp import TCPListener, dial
from .transport.impairment import ImpairmentController
from .tunnel.circuit import Circuit, TunnelHandle, TunnelManager
from .tunnel.endpoint import MessageEndpoint, bind_endpoint
from .tunnel.route import RouteSelector
from .tunnel.stream import TunnelStream


class Node:
    def __init__(
        self,
        config: NodeConfig,
        *,
        now_ms: Callable[[], int] | None = None,
        tunnel_byte_test: bool = False,
    ) -> None:
        self.config = config
        self.tunnel_byte_test = tunnel_byte_test
        self.messages: Messages | None = None
        self.marker: RelayMarker | None = None
        existing_identity = identity_key_path(config.state_dir).is_file()
        identity = load_identity(config.state_dir)
        self._identity = identity
        public_key = identity.public_key().public_bytes_raw()
        node_id = node_id_from_public_key(public_key)
        self.contact = {
            "node_id": node_id,
            "identity_algorithm": "Ed25519",
            "identity_public_key": public_key,
            "host": config.host,
            "port": config.port,
        }
        self.events = Events(
            config.state_dir / "events.jsonl", node_id, config.log_level
        )
        self.impairment = ImpairmentController(config.transport.impairment)
        self.events.impairment(
            "impairment_model",
            "node-config",
            "local",
            **asdict(config.transport.impairment),
        )
        self.routing = (
            RoutingTable(
                node_id, self._probe, self.events, bucket_size=config.dht.K_BUCKET_SIZE
            )
            if config.dht is not None
            else None
        )
        self._observations: dict[bytes, asyncio.Task] = {}
        self._held_lookup: tuple[bytes, bytes, int] | None = None
        self.events.emit(
            "identity_ready",
            public_node_id=node_id.hex(),
            source="loaded" if existing_identity else "created",
        )
        self.records: RecordService | None = None
        self.maintenance: Maintenance | None = None
        handlers = {PING: self._ping, FIND_NODE_REQUEST: self._find_node}
        if self.routing is not None:
            store = RecordStore(
                config.state_dir / "dht.sqlite",
                now_ms or (lambda: time_ns() // 1_000_000),
            )
            self.records = RecordService(
                Contact.from_wire(self.contact),
                self.routing,
                store,
                self.events,
                self._query,
                self._request,
                timeout_s=config.dht.lookup_timeout_ms / 1000,
                alpha=config.dht.ALPHA,
                replication_factor=config.dht.REPLICATION_FACTOR,
            )
            self.maintenance = Maintenance(
                config.dht,
                identity,
                self.records,
                self.routing,
                self.lookup_node,
                self.events,
            )
            handlers.update(
                {
                    STORE_REQUEST: self._store_record,
                    FIND_VALUE_REQUEST: self._find_value,
                }
            )
        self.tunnels = None
        if self.routing is not None:
            selector = RouteSelector(
                config.tunnel,
                Contact.from_wire(self.contact),
                self.routing,
                self.lookup_node,
                self.events,
            )
            self.tunnels = TunnelManager(
                config.tunnel,
                selector,
                self._connect_tunnel,
                self._probe,
                self.events,
                hop_timeout_s=config.transport.READ_TIMEOUT_MS / 1000,
            )
        self._dispatcher = Dispatcher(
            handlers, self.tunnels.accept if self.tunnels is not None else None
        )
        self.listener: TCPListener | None = None
        self.credentials: TLSCredentials | None = None

    def enrollment_certificate(self) -> bytes:
        return prepare_certificate(self.config.state_dir, self._identity)

    def install_ticket(self, certificate: bytes, ticket: bytes) -> None:
        security = self.config.security
        if security is None:
            raise ValueError("security configuration is required")
        run_id = bytes.fromhex(security.run_id)
        local_id = self.contact["node_id"]
        admission = Admission(run_id, local_id, certificate, ticket)
        authority = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(security.authority_public_key)
        )
        admission.verify(authority, run_id, expected_peer=local_id)
        write_identity_file(admission_path(self.config.state_dir), admission.encode())

    async def start(self) -> None:
        if self.config.security is None:
            raise ValueError("mutual TLS admission configuration is required")
        self.credentials = TLSCredentials.load(
            self.config.state_dir, self.config.security, self.contact["node_id"]
        )
        if self.tunnels is not None and not self.tunnel_byte_test:
            files = (
                Files(self.config.state_dir, self.config.app, self.events)
                if self.config.app.files_enabled
                else None
            )
            self.messages = Messages(
                self._build_message_endpoint,
                MessageHistory(self.config.state_dir / "app.sqlite"),
                self.events,
                files,
            )
            await self.messages.start()
            self.tunnels.on_destination = lambda circuit: self.messages.listen(
                self._message_endpoint(circuit, True)
            )
        allowed = frozenset(self._dispatcher.handlers)
        if self.tunnels is not None:
            allowed |= {BUILD}
        self.listener = TCPListener(
            self.config,
            self.events,
            allowed,
            self._dispatcher.serve,
            credentials=self.credentials,
            impairment=self.impairment,
        )
        await self.listener.start()

    async def close(self) -> None:
        try:
            if self.maintenance is not None:
                await self.maintenance.close()
            if self.tunnels is not None:
                await self.tunnels.close()
            if self.messages is not None:
                await self.messages.close()
            if self.listener is not None:
                await self.listener.close()
            observations = tuple(self._observations.values())
            for task in observations:
                task.cancel()
            await asyncio.gather(*observations, return_exceptions=True)
        finally:
            if self.records is not None:
                self.records.store.close()
            self.events.close()

    def _dht(self) -> RoutingTable:
        if self.routing is None:
            raise ValueError("DHT is disabled in this transport configuration")
        return self.routing

    async def join(self, bootstrap_peers: tuple[Seed, ...]) -> LookupResult | None:
        result = await join(
            bootstrap_peers, self._dht(), self._ping_peer, self.lookup_node, self.events
        )
        (self.config.state_dir / "routing-bootstrap.json").write_text(
            json.dumps(self.get_network_state()),
            encoding="utf-8",
        )
        self.maintenance.start()
        return result

    async def lookup_node(self, target_id: bytes) -> LookupResult:
        routing = self._dht()
        return await lookup_node(
            target_id,
            routing,
            self._query,
            self.events,
            timeout_s=self.config.dht.lookup_timeout_ms / 1000,
            alpha=self.config.dht.ALPHA,
        )

    def get_network_state(self) -> dict:
        return {
            **self._dht().snapshot(),
            "pending_observations": len(self._observations),
        }

    def _tunnel_manager(self) -> TunnelManager:
        if self.tunnels is None:
            raise ValueError("tunnels require a DHT configuration")
        return self.tunnels

    async def build_tunnel(self, destination: bytes) -> TunnelHandle:
        tunnels = self._tunnel_manager()
        circuit = await tunnels.build(destination)
        if not self.tunnel_byte_test:
            try:
                await self._message_endpoint(circuit, False).open()
            except (OSError, ValueError, asyncio.CancelledError):
                await tunnels.close_tunnel(circuit.tunnel_id)
                raise
        return circuit.handle()

    def _message_endpoint(self, circuit: Circuit, server_side: bool) -> MessageEndpoint:
        return bind_endpoint(
            circuit,
            server_side,
            self._tunnel_manager(),
            self.credentials,
            self.config.transport,
            self.events,
        )

    async def _build_message_endpoint(self, destination: bytes) -> MessageEndpoint:
        circuit = await self._tunnel_manager().build(destination)
        return self._message_endpoint(circuit, False)

    def get_tunnel_stream(self, tunnel_id: bytes) -> TunnelStream:
        if not self.tunnel_byte_test:
            raise ValueError("raw exchange requires the I05 test mode")
        return self._tunnel_manager().endpoint(tunnel_id)

    def _message_service(self) -> Messages:
        if self.messages is None:
            raise ValueError("text service requires an active DHT node")
        return self.messages

    async def send_text(
        self, destination: bytes, text: str, message_id: bytes | None = None
    ) -> dict:
        return await self._message_service().send(
            destination, text, message_id=message_id
        )

    async def send_via_tunnel(
        self, tunnel_id: bytes, text: str, message_id: bytes | None = None
    ) -> dict:
        self._tunnel_manager().endpoint(tunnel_id)
        circuit = self.tunnels.circuits[tunnel_id]
        if circuit.index != 0:
            raise ValueError("outbound message requires the initiating endpoint")
        endpoint = self._message_endpoint(circuit, False)
        return await self._message_service().send(
            endpoint.destination_id, text, message_id=message_id, circuit=endpoint
        )

    async def measure_text_session(
        self, destination: bytes, text: str, count: int
    ) -> list[dict]:
        id_number(destination)
        return await self._message_service().measure_session(destination, text, count)

    def message_history(self) -> dict:
        return self._message_service().history.snapshot()

    async def send_file(
        self, destination: bytes, path: Path, file_id: bytes | None = None
    ) -> dict:
        id_number(destination)
        return await self._message_service().send_file(
            destination, path, file_id=file_id
        )

    def drop_next_file_ack(self, phase: str) -> None:
        if phase not in ("begin", "block", "end"):
            raise ValueError("invalid file ACK phase")
        self._message_service().drop_file_ack = phase

    def update_impairment(self, **changes) -> dict:
        return asdict(self.impairment.update(self.events, "lab-control", **changes))

    def observe_marker(self, marker: bytes) -> None:
        self.marker = RelayMarker(marker)
        self._tunnel_manager().observe_relay = self.marker.observe

    def hold_next_ack(self) -> None:
        service = self._message_service()

        async def hold(circuit: MessageEndpoint) -> None:
            service.before_ack = None
            self.events.tunnel("ack_held", circuit.tunnel_id)
            await circuit.wait_closed()
            raise ConnectionError("held acknowledgement discarded")

        service.before_ack = hold

    def hold_lookup_reply(
        self, source: bytes, target: bytes, delay_ms: int | None = None
    ) -> None:
        id_number(source)
        id_number(target)
        if delay_ms is None:
            delay_ms = self.config.transport.READ_TIMEOUT_MS
        if type(delay_ms) is not int or not 1 <= delay_ms <= 120_000:
            raise ValueError("invalid lab lookup delay")
        self._held_lookup = (source, target, delay_ms)

    def get_tunnel_state(self) -> dict:
        return self._tunnel_manager().snapshot()

    async def close_tunnel(self, tunnel_id: bytes) -> None:
        await self._tunnel_manager().close_tunnel(tunnel_id)

    def _record_service(self) -> RecordService:
        if self.records is None:
            raise ValueError("DHT is disabled in this transport configuration")
        return self.records

    async def put_record(
        self, key: bytes, signed_record: dict, ttl: int
    ) -> ReplicationResult:
        id_number(key)
        return await self._record_service().put(key, signed_record, ttl)

    async def get_record(self, key: bytes) -> dict | None:
        id_number(key)
        return await self._record_service().get(key)

    async def publish_record(self) -> tuple[dict, ReplicationResult]:
        self._record_service()
        return await self.maintenance.publish_owner()

    async def _store_record(self, body: dict) -> dict:
        key, record = body["key"], body["record"]
        status = self._record_service().receive_store(key, record)
        return {
            "key": key,
            "sequence_number": record["sequence_number"],
            "status": status,
        }

    async def _find_value(self, body: dict) -> dict:
        return self._record_service().find_local(body["key"])

    def _observe(self, contact: Contact, *, confirmed: bool = False) -> None:
        if (
            self.routing is None
            or contact.node_id == self.routing.local_id
            or contact.node_id in self._observations
        ):
            return
        if len(self._observations) >= self.config.transport.max_pending_rpc:
            self.events.emit(
                "observation_limit", level="WARNING", peer_id=contact.node_id.hex()
            )
            return
        task = asyncio.create_task(self.routing.observe(contact, confirmed=confirmed))
        self._observations[contact.node_id] = task
        task.add_done_callback(
            lambda completed: self._observation_done(contact.node_id, completed)
        )

    def _observation_done(self, node_id: bytes, task: asyncio.Task) -> None:
        self._observations.pop(node_id, None)
        if not task.cancelled() and task.exception() is not None:
            self.events.emit("observation_failed", level="ERROR", peer_id=node_id.hex())

    async def _request(
        self, peer: Seed | Contact, kind: MessageType, body: dict
    ) -> dict:
        try:
            connection = await self._connect(peer.host, peer.port, peer.node_id)
        except HandshakeError as exc:
            raise RpcError(str(exc)) from exc
        except TimeoutError as exc:
            raise RpcError("connect_timeout") from exc
        except OSError as exc:
            raise RpcError("connect_error") from exc
        client = RpcClient(connection, peer.node_id)
        try:
            return await client.request(kind, body)
        finally:
            await client.close()

    async def _connect(
        self, host: str, port: int, peer_id: bytes, allowed_types=RESPONSES
    ):
        if self.credentials is None:
            raise HandshakeError("local_admission_required")
        return await dial(
            host,
            port,
            self.config.transport,
            self.events,
            allowed_types,
            credentials=self.credentials,
            expected_peer=peer_id,
            impairment=self.impairment,
        )

    async def _connect_tunnel(self, contact: Contact):
        return await self._connect(
            contact.host, contact.port, contact.node_id, TUNNEL_TYPES
        )

    async def _rpc(
        self, peer: Seed | Contact, kind: MessageType, body: dict
    ) -> tuple[Contact, dict]:
        response = await self._request(peer, kind, {"sender": self.contact, **body})
        responder = Contact.from_wire(response["responder"])
        if (responder.host, responder.port) != (peer.host, peer.port):
            raise RpcError("unexpected_rpc_endpoint")
        return responder, response

    async def _ping_peer(self, peer: Seed | Contact) -> Contact:
        started = monotonic_ns()
        try:
            contact, _ = await self._rpc(
                peer, PING, {"timestamp_ms": time_ns() // 1_000_000}
            )
        except RpcError as exc:
            self.events.emit("ping", peer_id=peer.node_id.hex(), outcome=str(exc))
            raise
        self.events.emit(
            "ping",
            peer_id=peer.node_id.hex(),
            outcome="ok",
            rtt_ms=(monotonic_ns() - started) / 1e6,
        )
        return contact

    async def _probe(self, contact: Contact) -> bool:
        with suppress(RpcError):
            return await self._ping_peer(contact) == contact
        return False

    async def _query(self, peer: Contact, target_id: bytes) -> list[Contact]:
        responder, reply = await self._rpc(
            peer, FIND_NODE_REQUEST, {"target_node_id": target_id}
        )
        self._observe(responder, confirmed=True)
        return [Contact.from_wire(contact) for contact in reply["contacts"]]

    async def exercise(
        self, host: str, port: int, expected_peer: bytes, count: int
    ) -> int:
        if len(expected_peer) != 32 or expected_peer == self.contact["node_id"]:
            raise ValueError("invalid remote NodeID")
        if type(count) is not int or not 1 <= count <= 100:
            raise ValueError("invalid exercise count")

        async def batch(indices: range) -> None:
            connection = await self._connect(host, port, expected_peer)
            client = RpcClient(connection, expected_peer)
            try:
                for index in indices:
                    if index % 2:
                        await client.request(
                            PING,
                            {
                                "sender": self.contact,
                                "timestamp_ms": time_ns() // 1_000_000,
                            },
                        )
                    else:
                        await client.request(
                            FIND_NODE_REQUEST,
                            {
                                "sender": self.contact,
                                "target_node_id": index.to_bytes(32, "big"),
                            },
                        )
            finally:
                await client.close()

        batches = [range(0, count, 2), range(1, count, 2)]
        async with asyncio.TaskGroup() as group:
            for indices in batches:
                if indices:
                    group.create_task(batch(indices))
        return count

    async def _ping(self, body: dict) -> dict:
        if self.routing is not None:
            self._observe(Contact.from_wire(body["sender"]))
        return {
            "responder": self.contact,
            "ping_timestamp_ms": body["timestamp_ms"],
            "responder_timestamp_ms": time_ns() // 1_000_000,
        }

    async def _find_node(self, body: dict) -> dict:
        contacts = []
        if self.routing is not None:
            sender = Contact.from_wire(body["sender"])
            held = self._held_lookup
            if held is not None and held[:2] == (
                sender.node_id,
                body["target_node_id"],
            ):
                self._held_lookup = None
                self.events.lookup_reply_held(sender.node_id, body["target_node_id"])
                await asyncio.sleep(held[2] / 1000)
            self._observe(sender)
            contacts = self.routing.closest(
                body["target_node_id"],
                exclude=sender.node_id,
                limit=self.routing.bucket_size,
            )
        return {
            "responder": self.contact,
            "target_node_id": body["target_node_id"],
            "contacts": [contact.wire() for contact in contacts],
        }
