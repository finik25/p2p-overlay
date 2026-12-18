"""Live defense console for one isolated, mutually authenticated loopback stand."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
import shlex
import shutil
import ssl
import subprocess
from time import monotonic, sleep, time_ns
from uuid import uuid4

from overlay.config import (
    ALPHA,
    K_BUCKET_SIZE,
    REPLICATION_FACTOR,
    load_config,
    load_profile,
)
from overlay.dht.records import record_key
from overlay.protocol.frame import PROTOCOL_VERSION
from .message_scenario import _capture_delivery
from .runner import (
    ROOT,
    ChildNode,
    ControlError,
    RunAuthority,
    _contact_ids,
    _control,
    _node_config,
    _ports_available,
    _settle,
    _snapshot,
    _source_digest,
    _write_json,
    close_children,
)
from .scenarios import _events, _stop_victim, interrupt_delivery
from .stand import seeds_for


@dataclass
class Peer:
    name: str
    ready: dict
    child: ChildNode

    @property
    def uid(self) -> str:
        return self.ready["node_id"]

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.ready['port']}"

    @property
    def alive(self) -> bool:
        return self.child.process.poll() is None


def _git(*args: str) -> str:
    if not shutil.which("git"):
        return ""
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=5
    )
    return result.stdout.strip() if result.returncode == 0 else ""


class Defense:
    def __init__(self, directory: Path, state: Path, args: argparse.Namespace) -> None:
        self.directory = directory
        self.state = state
        self.args = args
        self.authority = RunAuthority()
        self.peers: dict[str, Peer] = {}
        self.children: list[ChildNode] = []
        self.suggestion: tuple[Peer, Peer]
        self.endpoints: tuple[Peer, Peer] | None = None
        self.publication: dict | None = None
        self.last_message: tuple[str, dict] | None = None
        self.settings = {
            "dht": {
                "K_BUCKET_SIZE": args.k,
                "ALPHA": args.alpha,
                "REPLICATION_FACTOR": args.replicas,
                "ttl_s": args.ttl,
                "republish_s": min(100, args.ttl // 2),
            },
            "tunnel": {"relay_count": args.relays, "max_hops": max(6, args.relays + 1)},
        }
        if args.rpc_timeout_ms is not None:
            self.settings["transport"] = {"READ_TIMEOUT_MS": args.rpc_timeout_ms}

    def event(self, event: str, **fields) -> None:
        with (self.directory / "defense.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"event": event, **fields}, ensure_ascii=False) + "\n")

    def start_peer(self, index: int, seeds: list[Peer]) -> Peer:
        name = f"n{index:02}"
        port = self.args.base_port + index
        path = _node_config(
            self.directory / "configs",
            self.state / name,
            index,
            port,
            [peer.ready for peer in seeds],
            security=self.authority.config,
            overrides=self.settings,
        )
        child, ready = self.start_process(path, name)
        peer = Peer(name, ready, child)
        self.peers[name] = peer
        self.event(
            "joined", node=name, ready=ready, seeds=[seed.name for seed in seeds]
        )
        return peer

    def start_process(self, path: Path, label: str) -> tuple[ChildNode, dict]:
        child = ChildNode(
            path,
            load_config(path),
            self.directory / "logs" / f"{label}.stderr.log",
            test_mode=("--lab-faults", "--message-test"),
        )
        self.children.append(child)
        return child, child.receive_ready(self.authority)

    def pair_options(self, tables: list[dict]) -> list[tuple[Peer, Peer]]:
        ids = {snapshot["node_id"]: _contact_ids(snapshot) for snapshot in tables}
        options = []
        peers = [peer for peer in self.peers.values() if peer.alive]
        for source in peers:
            initial = ids[source.uid]
            for target in peers:
                if target.uid in initial or source is target:
                    continue
                nearest = sorted(
                    initial, key=lambda uid: int(uid, 16) ^ int(target.uid, 16)
                )[: min(self.args.alpha, self.args.k)]
                # Choose a good demonstration input using measured snapshots.
                # The actual lookup receives only the requested target NodeID.
                if any(target.uid in ids.get(uid, ()) for uid in nearest):
                    options.append((source, target))
                    break
        return options

    def start(self, n: int, scheme: str) -> None:
        _ports_available(range(self.args.base_port, self.args.base_port + n))
        ordered = []
        for index in range(n):
            seeds = [ordered[i] for i in seeds_for(scheme, index)]
            ordered.append(self.start_peer(index, seeds))
        tables = _settle(self.children)
        options = self.pair_options(tables)
        if len(options) < self.args.suggestion:
            raise RuntimeError("no requested multihop suggestion in the fresh stand")
        self.suggestion = options[self.args.suggestion - 1]
        _write_json(self.directory / "routing-ready.json", tables)
        self.event(
            "suggestion",
            source=self.suggestion[0].name,
            target=self.suggestion[1].name,
            target_id=self.suggestion[1].uid,
            target_address=self.suggestion[1].address,
        )

    def peer(self, selector: str) -> Peer:
        if selector in self.peers:
            return self.peers[selector]
        for peer in self.peers.values():
            if peer.uid == selector.lower():
                return peer
        raise ValueError(f"unknown stand node: {selector}")

    def name(self, uid: str) -> str:
        return next((p.name for p in self.peers.values() if p.uid == uid), uid[:12])

    def endpoints_for_message(self) -> tuple[Peer, Peer]:
        if self.endpoints is None:
            raise ValueError("run a successful lookup first")
        source, target = self.endpoints
        if not source.alive or not target.alive:
            raise ValueError("the selected sender or receiver has stopped")
        return source, target

    def roster(self, _args) -> None:
        for peer in self.peers.values():
            state = "up" if peer.alive else "stopped"
            print(f"{peer.name}  {peer.address:>16}  {peer.uid}  {state}")

    def buckets(self, args) -> None:
        if args.source is None:
            options = self.pair_options(
                [_snapshot(peer.child) for peer in self.peers.values() if peer.alive]
            )
            if len(options) >= self.args.suggestion:
                self.suggestion = options[self.args.suggestion - 1]
            target = self.suggestion[1]
            print(f"  suggested target {target.name}  {target.address}  {target.uid}")
        source = self.peer(args.source) if args.source else self.suggestion[0]
        snapshot = _snapshot(source.child)
        self.event("buckets", node=source.name, snapshot=snapshot)
        print(f"{source.name} {source.uid}   contacts={snapshot['contact_count']}")
        for bucket in snapshot["buckets"]:
            if bucket["contacts"]:
                peers = " ".join(self.name(c["node_id"]) for c in bucket["contacts"])
                print(f"  bucket {bucket['index']:3}: {peers}")

    def stop(self, peer: Peer, reason: str) -> None:
        data, _ = _stop_victim(peer.child)
        self.event("stopped", node=peer.name, victim=peer.uid, reason=reason, **data)
        print(f"STOP {peer.name} {peer.uid}  pid={data['pid']}  {reason}", flush=True)

    def lookup(self, args) -> None:
        source = self.peer(args.source) if args.source else self.suggestion[0]
        target = self.peers.get(args.target)
        if args.target is None:
            target = self.suggestion[1]
        uid = target.uid if target else args.target.lower()
        if len(bytes.fromhex(uid)) != 32:
            raise ValueError("target must be a stand label or a 64-digit hex NodeID")
        if args.stop:
            victim = self.peer(args.stop)
            if source is victim:
                raise ValueError(
                    "choose a live initiator distinct from the stopped node"
                )
            self.stop(victim, "lookup")
        snapshot = _snapshot(source.child)
        if args.hold:
            if args.hold == "first":
                nearest = sorted(
                    _contact_ids(snapshot),
                    key=lambda peer: int(peer, 16) ^ int(uid, 16),
                )[: min(self.args.alpha, self.args.k)]
                held = next((self.peer(p) for p in nearest if self.peer(p).alive), None)
                if held is None:
                    raise ValueError("no live first-wave candidate")
            else:
                held = self.peer(args.hold)
            timeout = source.child.config.transport.READ_TIMEOUT_MS
            _control(
                held.child,
                "hold_lookup_reply",
                source_id=source.uid,
                target_id=uid,
                delay_ms=min(timeout + 500, 120_000),
            )
            print(f"HOLD {held.name}  READ_TIMEOUT_MS={timeout}")
        print(
            f"FIND_NODE {source.name} → {self.name(uid)}  target_id={uid}", flush=True
        )
        result = _control(source.child, "lookup_node", target_id=uid)["lookup"]
        start = next(
            row
            for row in _events(source.child)
            if row["event"] == "lookup_started"
            and row["lookup_id"] == result["lookup_id"]
        )
        print(
            f"  initial ({len(start['initial_ids'])}): "
            + ", ".join(self.name(p) for p in start["initial_ids"])
            + f"  target_known_before={result['target_known_before']}"
        )
        discovered = None
        for iteration in result["iterations"]:
            for attempt in iteration["attempts"]:
                via = attempt["discovered_via"]
                referrals = ",".join(self.name(p) for p in attempt["referrals"])
                print(
                    f"  {iteration['number']}  {self.name(attempt['peer_id'])} "
                    f"{attempt['outcome']} → [{referrals}]"
                    + (f"  via {self.name(via)}" if via else "")
                )
                if attempt["peer_id"] == uid and attempt["outcome"] == "ok":
                    discovered = via
        multi = not result["target_known_before"] and discovered is not None
        self.event(
            "find_node",
            initial_ids=start["initial_ids"],
            confirmed_multihop=multi,
            **result,
        )
        print(
            f"  {result['status']}  rpc_count={result['rpc_count']}  "
            f"{result['elapsed_ms']:.1f} ms  multihop={multi}"
        )
        if result["found"]:
            contact = result["closest"][0]
            address = f"{contact['host']}:{contact['port']}"
            print(f"  {contact['node_id']}  address={address}")
            if args.address is not None and address != args.address:
                raise RuntimeError(
                    f"expected address {args.address}, observed {address}"
                )
            if any(peer.uid == uid for peer in self.peers.values()):
                self.endpoints = source, self.peer(uid)
                self.last_message = None
        expect = args.expect or (
            "multihop" if args.source is None and args.target is None else "any"
        )
        if (
            (expect == "multihop" and not multi)
            or (expect == "found" and not result["found"])
            or (expect == "missing" and result["found"])
        ):
            raise RuntimeError(f"lookup did not match expectation: {expect}")

    def ping(self, args) -> None:
        source = self.peer(args.source) if args.source else self.suggestion[0]
        host, port = args.address.rsplit(":", 1)
        if host != "127.0.0.1":
            raise ValueError("the defense stand uses 127.0.0.1")
        uid = (
            self.peers[args.node_id].uid if args.node_id in self.peers else args.node_id
        )
        result = _control(
            source.child,
            "exercise",
            host=host,
            port=int(port),
            expected_peer=uid,
            count=1,
        )
        self.event(
            "pinned_ping",
            peer_id=uid,
            address=args.address,
            exchanges=result["exchanges"],
        )
        print(
            f"mTLS PING {args.address}  expected_node_id={uid}  exchanges={result['exchanges']}"
        )

    def owner(self, value: str | None) -> Peer:
        if value is None:
            return self.endpoints_for_message()[1]
        for peer in self.peers.values():
            key = record_key(bytes.fromhex(peer.uid)).hex()
            if value.lower() in (peer.name, peer.uid, key):
                return peer
        raise ValueError(
            "choose the owner label, its NodeID, or SHA-256('node:' || NodeID)"
        )

    def record(self, args) -> None:
        owner = self.owner(args.key)
        if not owner.alive:
            raise ValueError("choose a live record owner")
        self.publication = _control(owner.child, "publish_record")
        publication = self.publication
        record = publication["record"]
        holders = publication["replication"]["acknowledgements"]
        self.event(
            "store",
            owner=owner.uid,
            key=publication["key"],
            sequence_number=record["sequence_number"],
            expires_at=record["expires_at"],
            **publication["replication"],
        )
        print(
            f"STORE {owner.name}  key={publication['key']}\n"
            f"  sequence_number={record['sequence_number']}  TTL={self.args.ttl} s"
        )
        for i, uid in enumerate(holders, 1):
            print(f"  ACK {i}: {self.name(uid)} {uid}")
        if len(holders) != self.args.replicas:
            raise RuntimeError(
                f"expected {self.args.replicas} STORE ACKs, got {len(holders)}"
            )
        if args.expire:
            self.read_record("none")
            self.stop(owner, "prevent_republish")
            remaining = max(0, record["expires_at"] / 1000 - time_ns() / 1e9)
            print(
                f"Waiting {remaining:.1f} s for signed expires_at={record['expires_at']}",
                flush=True,
            )
            sleep(remaining + 0.1)
            self.read_record("none", expired=True)
        else:
            self.read_record(args.stop)

    def read(self, args) -> None:
        self.read_record(args.stop)

    def read_record(self, selection: str, *, expired: bool = False) -> None:
        if self.publication is None:
            raise ValueError("publish a record first")
        publication = self.publication
        holders = [
            self.peer(uid) for uid in publication["replication"]["acknowledgements"]
        ]
        preferred = self.endpoints[0] if self.endpoints else self.suggestion[0]
        protected = self.endpoints or self.suggestion
        if selection == "auto":
            eligible = [
                peer for peer in holders if peer.alive and peer not in protected
            ]
            if not eligible:
                raise ValueError("select a holder explicitly, or use --stop none")
            victims = [min(eligible, key=lambda peer: peer.name == "n00")]
        elif selection == "all":
            victims = holders
        elif selection == "none":
            victims = []
        else:
            victims = []
            for item in selection.split(","):
                if item.isdecimal():
                    if not 1 <= int(item) <= len(holders):
                        raise ValueError(f"unknown STORE ACK index: {item}")
                    victims.append(holders[int(item) - 1])
                else:
                    victims.append(self.peer(item))
            if any(peer not in holders for peer in victims):
                raise ValueError("stop only a confirmed holder of this publication")
        for peer in victims:
            if peer.alive:
                self.stop(peer, "holder")
        live = {peer.uid for peer in holders if peer.alive}
        expect_missing = expired or not live
        readers = [
            peer for peer in self.peers.values() if peer.alive and peer not in holders
        ]
        readers.sort(key=lambda peer: peer is not preferred)
        key = publication["key"]
        for reader in readers:
            value = _control(reader.child, "get_record", key=key)["record"]
            trace = next(
                row
                for row in reversed(_events(reader.child))
                if row["event"] == "record_lookup" and row["key"] == key
            )
            replicas = sorted(live.intersection(trace["replica_ids"]))
            self.event(
                "find_value",
                reader=reader.uid,
                live_confirmed_replicas=replicas,
                trace=trace,
            )
            print(
                f"FIND_VALUE {reader.name}  outcome={trace['outcome']}  "
                f"rpc_count={trace['rpc_count']}  local_match={trace['local_match']}"
            )
            if expect_missing:
                if value is not None:
                    raise RuntimeError(
                        "a record was still available after the requested failure"
                    )
                return
            if value == publication["record"] and replicas and not trace["local_match"]:
                for uid in replicas:
                    print(
                        f"  live replica {self.name(uid)} {uid}  sequence_number={trace['sequence_number']}"
                    )
                address = value["addresses"][0]
                print(
                    f"  owner {self.name(value['node_id'])}  {address['host']}:{address['port']}"
                )
                return
        raise RuntimeError(
            "no reader confirmed the publication from a live remote replica"
        )

    def build_path(self, source: Peer, target: Peer) -> dict:
        circuit = _control(source.child, "build_tunnel", destination=target.uid)[
            "tunnel"
        ]
        self.show_path(circuit)
        self.event("path_ready", **circuit)
        return circuit

    def show_path(self, circuit: dict) -> None:
        route = " → ".join(self.name(uid) for uid in circuit["route"])
        print(f"  route {route}  tunnel_id={circuit['tunnel_id']}", flush=True)

    def show_ack(self, source: Peer, target: Peer, text: str, ack: dict) -> None:
        rows = _control(target.child, "message_history")["history"]["incoming"]
        matching = [
            row
            for row in rows
            if row["sender_id"] == source.uid and row["message_id"] == ack["message_id"]
        ]
        if len(matching) != 1 or matching[0]["text"] != text:
            raise RuntimeError(
                "receiver history did not contain exactly one matching message"
            )
        preview = (
            text if len(text) <= 140 else f"{len(text.encode('utf-8'))} UTF-8 bytes"
        )
        print(
            f"  APP_ACK {ack['status']}  message_id={ack['message_id']}  "
            f"attempt={ack['attempt']}  session_id={ack['session_id']}\n"
            f"  history[{target.name}]: count={len(matching)}  {preview!r}"
        )
        self.event("ack", receiver=target.uid, history_count=len(matching), **ack)

    def send(self, args) -> None:
        source, target = self.endpoints_for_message()
        if args.bytes is not None and args.bytes < 0:
            raise ValueError("message size cannot be negative")
        text = "x" * args.bytes if args.bytes is not None else args.text
        if args.stop_recipient:
            self.stop(target, "recipient")
            try:
                _control(source.child, "build_tunnel", destination=target.uid)
            except ControlError:
                rejected = next(
                    row
                    for row in reversed(_events(source.child))
                    if row["event"] == "route_candidate_rejected"
                    and row.get("peer_id") == target.uid
                    and row["reason"] == "destination_unavailable"
                )
                self.event(
                    "recipient_unavailable", recipient=target.uid, rejection=rejected
                )
                print(
                    "route_candidate_rejected destination_unavailable  APP_ACK=absent"
                )
                return
            raise RuntimeError("stopped recipient unexpectedly reached")
        if len(text.encode("utf-8")) > 32768:
            try:
                _control(source.child, "send_text", destination=target.uid, text=text)
            except ControlError as exc:
                if exc.code != "BAD_SCHEMA":
                    raise
                self.event(
                    "message_limit",
                    bytes=args.bytes or len(text.encode("utf-8")),
                    code=exc.code,
                )
                print(
                    f"APP_MESSAGE: BAD_SCHEMA  text_utf8_bytes={args.bytes or len(text.encode('utf-8'))}  APP_ACK=absent"
                )
                return
            raise RuntimeError("oversize text was unexpectedly accepted")
        check_relay = not args.no_capture and 2 <= len(text.encode("utf-8")) <= 128

        def deliver():
            circuit = self.build_path(source, target)
            relays = [self.peer(uid) for uid in circuit["route"][1:-1]]
            if check_relay:
                for relay in relays:
                    _control(relay.child, "observe_marker", marker=text)
            ack = _control(
                source.child,
                "send_via_tunnel",
                tunnel_id=circuit["tunnel_id"],
                text=text,
            )["delivery"]
            return ack, circuit, relays

        if args.no_capture:
            ack, _, _ = deliver()
        else:
            (ack, circuit, relays), audit = _capture_delivery(
                [peer.ready["port"] for peer in self.peers.values() if peer.alive],
                self.directory,
                deliver,
                text=text,
                filename=f"message-{uuid4().hex[:8]}.pcapng",
            )
            self.event("capture", tunnel_id=circuit["tunnel_id"], **audit)
            print(
                f"  {audit['file']}: TCP data packets={audit['tcp_data_packets']}  "
                f"phrase_matches={audit['marker_matches']}"
            )
            if check_relay:
                for relay in relays:
                    counts = _control(relay.child, "marker_counts")["counts"][
                        circuit["tunnel_id"]
                    ]
                    self.event(
                        "relay_marker",
                        relay=relay.uid,
                        tunnel_id=circuit["tunnel_id"],
                        **counts,
                    )
                    print(f"  relay {relay.name} after hop TLS: {counts}")
                    if counts["bytes"] == 0 or counts["matches"] != 0:
                        raise RuntimeError("relay plaintext check failed")
        if ack["status"] != "delivered":
            raise RuntimeError("a fresh message did not receive delivered")
        self.show_ack(source, target, text, ack)
        self.last_message = text, ack

    def replay(self, args) -> None:
        source, target = self.endpoints_for_message()
        if self.last_message is None:
            raise ValueError("send the initial message first")
        text, first = self.last_message
        if args.restart:
            config = (
                self.directory / "configs" / f"pilot-{int(target.name[1:]) + 1:02}.toml"
            )
            self.stop(target, "restart")
            target.child, ready = self.start_process(config, f"{target.name}-restarted")
            if target.uid != ready["node_id"]:
                raise RuntimeError("receiver identity changed after restart")
            self.event("restarted", node=target.name, ready=ready)
        ack = _control(
            source.child,
            "send_text",
            destination=target.uid,
            text=text,
            message_id=first["message_id"],
        )["delivery"]
        if (
            ack["status"] != "duplicate"
            or ack["message_id"] != first["message_id"]
            or ack["session_id"] == first["session_id"]
        ):
            raise RuntimeError("replay did not produce duplicate in a fresh session")
        self.show_ack(source, target, text, ack)

    def fail(self, args) -> None:
        source, target = self.endpoints_for_message()
        if self.last_message is None and args.text is None:
            raise ValueError("send the initial message or provide --text")
        aliases = {"first": 1, "last": self.args.relays}
        position = aliases[args.relay] if args.relay in aliases else int(args.relay)
        if not 1 <= position <= self.args.relays:
            raise ValueError("choose a relay position from 1 to the configured count")
        circuit = self.build_path(source, target)
        victim = self.peer(circuit["route"][position])
        if args.text is None:
            text, first = self.last_message
            message_id = first["message_id"]
        else:
            text, message_id = args.text, None
        print(
            f"INJECT active relay {victim.name} {victim.uid}  pid={victim.ready['pid']}",
            flush=True,
        )
        result = interrupt_delivery(
            source.child,
            target.child,
            victim.child,
            circuit,
            text=text,
            message_id=message_id,
        )
        self.event(
            "relay_failure", node=victim.name, previous_route=circuit["route"], **result
        )
        print(
            f"STOP {victim.name}  pid={result['stop']['pid']}  {result['stop']['utc']}"
        )
        for transition in result["states"]:
            print(f"  {transition['state']}  {transition['reason']}")
        print(f"  tunnel_rebuilt  {result['recovery_ms']:.1f} ms to APP_ACK")
        self.show_path(result["replacement"])
        self.show_ack(source, target, text, result["delivery"])
        self.last_message = text, result["delivery"]

    def join(self, args) -> None:
        seed = (
            self.peer(args.seed)
            if args.seed
            else next(p for p in self.peers.values() if p.alive)
        )
        if not seed.alive:
            raise ValueError("choose a live seed")
        index = len(self.peers)
        _ports_available([self.args.base_port + index])
        peer = self.start_peer(index, [seed])
        event = next(
            row for row in _events(peer.child) if row["event"] == "bootstrap_completed"
        )
        self.event("join_verified", node=peer.name, bootstrap=event)
        print(
            f"JOIN {peer.name} {peer.uid}  {peer.address}  via {seed.name}  "
            f"contacts={event['contact_count']}"
        )


def _shell_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="defense", description="Live stand commands")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("roster", help="show current node labels, addresses and IDs")
    buckets = commands.add_parser("buckets", help="show nonempty buckets")
    buckets.add_argument("--source")
    lookup = commands.add_parser("lookup", help="run FIND_NODE and show each RPC wave")
    lookup.add_argument("--source")
    lookup.add_argument("--target")
    lookup.add_argument("--address")
    lookup.add_argument("--stop", metavar="NODE")
    lookup.add_argument("--hold", metavar="FIRST_OR_NODE")
    lookup.add_argument("--expect", choices=("found", "missing", "multihop", "any"))
    ping = commands.add_parser("ping", help="verify an explicit address and NodeID pin")
    ping.add_argument("--source")
    ping.add_argument("--address", required=True)
    ping.add_argument("--node-id", required=True)
    record = commands.add_parser("record", help="sign and publish a record, then read")
    record.add_argument("--key", metavar="OWNER_OR_KEY")
    record.add_argument("--stop", default="auto", metavar="HOLDERS")
    record.add_argument("--expire", action="store_true")
    read = commands.add_parser("read", help="repeat FIND_VALUE for the current record")
    read.add_argument("--stop", default="none", metavar="HOLDERS")
    send = commands.add_parser(
        "send", help="deliver one phrase and check a fresh capture"
    )
    payload = send.add_mutually_exclusive_group(required=True)
    payload.add_argument("--text")
    payload.add_argument("--bytes", type=int)
    send.add_argument("--no-capture", action="store_true")
    send.add_argument("--stop-recipient", action="store_true")
    replay = commands.add_parser(
        "replay", help="reuse the last message_id in a new session"
    )
    replay.add_argument("--restart", action="store_true")
    fail = commands.add_parser(
        "fail", help="stop a selected relay while APP_ACK is pending"
    )
    fail.add_argument("--relay", default="2", metavar="POSITION")
    fail.add_argument("--text", help="send a fresh phrase during recovery")
    join = commands.add_parser(
        "join", help="start a fresh identity using a pinned seed"
    )
    join.add_argument("--seed")
    commands.add_parser("version", help="show the run's source digest and Git version")
    commands.add_parser("exit", help="close this stand and write the manifest")
    return parser


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-port", type=int, default=19601)
    parser.add_argument("--results", type=Path, default=ROOT / "results" / "defense")
    parser.add_argument("--state", type=Path, default=ROOT / "state" / "defense")
    parser.add_argument("--suggestion", type=int, default=1)
    parser.add_argument("--alpha", type=int, default=ALPHA)
    parser.add_argument("--k", type=int, default=K_BUCKET_SIZE)
    parser.add_argument("--replicas", type=int, default=REPLICATION_FACTOR)
    parser.add_argument("--relays", type=int, default=3)
    parser.add_argument("--ttl", type=int, default=240)
    parser.add_argument("--rpc-timeout-ms", type=int)
    args = parser.parse_args()
    profile = load_profile(ROOT / "configs" / "star.toml")["lab"]
    n = profile["N"]
    if args.suggestion < 1 or not 1 <= args.base_port <= 65536 - n:
        parser.error("invalid suggestion index or port range")
    started = monotonic()
    utc = datetime.now(timezone.utc)
    run_id = utc.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    directory = (args.results / run_id).resolve()
    state = (args.state / run_id).resolve()
    if state.is_relative_to(directory) or directory.is_relative_to(state):
        parser.error("results and private node state must use separate directories")
    for subdir in ("configs", "logs"):
        (directory / subdir).mkdir(parents=True)
    state.mkdir(parents=True)
    stand = Defense(directory, state, args)
    git_head = _git("rev-parse", "--verify", "HEAD")
    manifest = {
        "run_id": run_id,
        "started_utc": utc.isoformat(),
        "status": "failed",
        "source_sha256": _source_digest(),
        "commit": git_head or None,
        "tags": _git("tag", "--points-at", git_head).splitlines() if git_head else [],
        "package_version": version("p2p-overlay"),
        "protocol_version": PROTOCOL_VERSION,
        "openssl": ssl.OPENSSL_VERSION,
        "N": n,
        "scheme": profile["scheme"],
        "settings": stand.settings,
        "commands": [],
    }
    console = _shell_parser()
    try:
        stand.start(n, profile["scheme"])
        ready_s = monotonic() - started
        manifest["ready_s"] = ready_s
        source, target = stand.suggestion
        print(f"READY N={n}  startup={ready_s:.2f} s  results={directory}", flush=True)
        print(
            f"Suggested lookup {source.name} → {target.name} {target.address}\n"
            f"  target_id={target.uid}  key={record_key(bytes.fromhex(target.uid)).hex()}"
        )
        print("Commands: version, buckets, lookup, record, send, replay, fail, exit")
        manifest["status"] = "passed"
        while True:
            try:
                line = input("defense> ")
            except EOFError:
                break
            if not line.strip():
                continue
            tick = monotonic()
            command = line.split()[0]
            status = "passed"
            try:
                options = console.parse_args(shlex.split(line))
                if options.command == "exit":
                    break
                if options.command == "version":
                    for field in (
                        "package_version",
                        "protocol_version",
                        "commit",
                        "tags",
                        "source_sha256",
                    ):
                        print(f"{field}={manifest[field]}")
                else:
                    getattr(stand, options.command)(options)
            except SystemExit as exc:
                status = "failed" if exc.code else "passed"
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"ERROR {exc}")
                status = "failed"
            timing = {
                "command": command,
                "status": status,
                "seconds": monotonic() - tick,
            }
            manifest["commands"].append(timing)
            stand.event("command", **timing)
            if status == "failed":
                manifest["status"] = status
    except KeyboardInterrupt:
        manifest["status"] = "interrupted"
    finally:
        try:
            close_children(stand.children)
            for peer in stand.peers.values():
                shutil.copyfile(
                    peer.child.config.state_dir / "events.jsonl",
                    directory / "logs" / f"{peer.name}.jsonl",
                )
        finally:
            _write_json(directory / "manifest.json", manifest)
    return int(manifest["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
