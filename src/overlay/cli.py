"""CLI and JSON Lines control channel for a local node process."""

import argparse
import asyncio
from dataclasses import replace
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import sqlite3
import sys

from .config import NodeConfig, load_config
from .dht.records import record_from_json, record_json, record_key
from .node import Node
from .protocol.frame import ProtocolError
from .protocol.rpc import RemoteRpcError, RpcError
from .security.identity import locked_state


def _reply(**fields) -> None:
    print(json.dumps(fields), flush=True)


async def _tunnel_exchange(node: Node, tunnel_id: bytes, size: int, label: str) -> dict:
    if not node.tunnel_byte_test:
        raise ValueError("raw exchange requires the I05 test mode")
    if (
        type(size) is not int
        or not 1 <= size <= 120_000
        or label not in ("origin", "destination")
    ):
        raise ValueError("invalid tunnel test sample")
    stream = node.get_tunnel_stream(tunnel_id)

    async def send():
        stream.write(shake_256(label.encode("ascii")).digest(size))
        await stream.drain()

    async def receive():
        remaining = size
        digest = sha256()
        while remaining:
            data = await stream.read(min(remaining, 4096))
            if not data:
                raise ConnectionError("tunnel test stream ended early")
            remaining -= len(data)
            digest.update(data)
        return digest.hexdigest()

    async with asyncio.timeout(12):
        async with asyncio.TaskGroup() as group:
            group.create_task(send())
            received = group.create_task(receive())
    return {"received": size, "sha256": received.result()}


async def _enroll(node: Node) -> None:
    certificate = node.enrollment_certificate()
    _reply(
        event="enrollment",
        pid=os.getpid(),
        node_id=node.contact["node_id"].hex(),
        cert_der=certificate.hex(),
    )
    try:
        submission = json.loads(await asyncio.to_thread(sys.stdin.readline))
        if type(submission) is not dict or submission.keys() != {"command", "ticket"}:
            raise ValueError("invalid enrollment control message")
        if submission["command"] != "admit":
            raise ValueError("invalid enrollment command")
        ticket = bytes.fromhex(submission["ticket"])
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid enrollment control message") from exc
    node.install_ticket(certificate, ticket)


async def _run(
    config: NodeConfig,
    *,
    enroll: bool,
    tunnel_byte_test: bool,
    message_test: bool,
    lab_faults: bool = False,
) -> None:
    if config.security is None:
        raise ValueError("mutual TLS admission configuration is required")
    with locked_state(config.state_dir):
        node = Node(config, tunnel_byte_test=tunnel_byte_test)
        try:
            if enroll:
                await _enroll(node)
            await node.start()
            if config.dht is not None:
                await node.join(config.bootstrap_peers)
            _reply(
                event="ready",
                pid=os.getpid(),
                port=config.port,
                node_id=node.contact["node_id"].hex(),
            )
            while line := await asyncio.to_thread(sys.stdin.readline):
                command = {}
                try:
                    incoming = json.loads(line)
                    if not isinstance(incoming, dict):
                        raise ValueError("expected command object")
                    command = incoming
                    if command["command"] == "stop":
                        _reply(id=command.get("id"), status="ok")
                        break
                    if command["command"] == "snapshot":
                        result = {"snapshot": node.get_network_state()}
                    elif command["command"] == "build_tunnel":
                        circuit = await node.build_tunnel(
                            bytes.fromhex(command["destination"])
                        )
                        result = {"tunnel": circuit.as_json()}
                    elif command["command"] == "tunnel_state":
                        result = {"tunnels": node.get_tunnel_state()}
                    elif command["command"] == "tunnel_exchange":
                        result = await _tunnel_exchange(
                            node,
                            bytes.fromhex(command["tunnel_id"]),
                            command["size"],
                            command["label"],
                        )
                    elif command["command"] == "close_tunnel":
                        await node.close_tunnel(bytes.fromhex(command["tunnel_id"]))
                        result = {}
                    elif command["command"] in ("send_text", "send_via_tunnel"):
                        message_id = (
                            bytes.fromhex(command["message_id"])
                            if "message_id" in command
                            else None
                        )
                        if command["command"] == "send_text":
                            delivery = await node.send_text(
                                bytes.fromhex(command["destination"]),
                                command["text"],
                                message_id,
                            )
                        else:
                            delivery = await node.send_via_tunnel(
                                bytes.fromhex(command["tunnel_id"]),
                                command["text"],
                                message_id,
                            )
                        result = {"delivery": delivery}
                    elif lab_faults and command["command"] == "measure_text_session":
                        result = {
                            "samples": await node.measure_text_session(
                                bytes.fromhex(command["destination"]),
                                command["text"],
                                command["count"],
                            )
                        }
                    elif command["command"] == "message_history":
                        result = {"history": node.message_history()}
                    elif command["command"] == "send_file":
                        file_id = (
                            bytes.fromhex(command["file_id"])
                            if "file_id" in command
                            else None
                        )
                        transfer = await node.send_file(
                            bytes.fromhex(command["destination"]),
                            Path(command["path"]),
                            file_id,
                        )
                        result = {"transfer": transfer}
                    elif lab_faults and command["command"] == "drop_next_file_ack":
                        node.drop_next_file_ack(command["phase"])
                        result = {}
                    elif lab_faults and command["command"] == "set_impairment":
                        settings = command["settings"]
                        if type(settings) is not dict:
                            raise ValueError("invalid impairment settings")
                        result = {"impairment": node.update_impairment(**settings)}
                    elif lab_faults and command["command"] == "hold_lookup_reply":
                        node.hold_lookup_reply(
                            bytes.fromhex(command["source_id"]),
                            bytes.fromhex(command["target_id"]),
                            command.get("delay_ms"),
                        )
                        result = {}
                    elif (lab_faults or message_test) and command[
                        "command"
                    ] == "hold_next_ack":
                        node.hold_next_ack()
                        result = {}
                    elif message_test and command["command"] == "observe_marker":
                        node.observe_marker(command["marker"].encode("utf-8"))
                        result = {}
                    elif message_test and command["command"] == "marker_counts":
                        result = {"counts": node.marker.counts}
                    elif command["command"] == "lookup_node":
                        lookup = await node.lookup_node(
                            bytes.fromhex(command["target_id"])
                        )
                        result = {"lookup": lookup.as_json()}
                    elif command["command"] == "publish_record":
                        record, replicas = await node.publish_record()
                        result = {
                            "key": record_key(record["node_id"]).hex(),
                            "record": record_json(record),
                            "replication": replicas.as_json(),
                        }
                    elif command["command"] == "put_record":
                        replicas = await node.put_record(
                            bytes.fromhex(command["key"]),
                            record_from_json(command["record"]),
                            command["ttl"],
                        )
                        result = {"replication": replicas.as_json()}
                    elif command["command"] == "get_record":
                        record = await node.get_record(bytes.fromhex(command["key"]))
                        result = {
                            "record": record_json(record)
                            if record is not None
                            else None
                        }
                    elif command["command"] == "exercise":
                        completed = await node.exercise(
                            command["host"],
                            command["port"],
                            bytes.fromhex(command["expected_peer"]),
                            command["count"],
                        )
                        result = {"exchanges": completed}
                    else:
                        raise ValueError("unknown command")
                    _reply(id=command.get("id"), status="ok", **result)
                except (ProtocolError, RemoteRpcError) as exc:
                    _reply(
                        id=command.get("id"),
                        status="error",
                        code=exc.code if isinstance(exc, ProtocolError) else str(exc),
                    )
                except (
                    KeyError,
                    TypeError,
                    ValueError,
                    RpcError,
                    OSError,
                    sqlite3.Error,
                    ExceptionGroup,
                ):
                    _reply(id=command.get("id"), status="error")
        finally:
            await node.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument("--port", type=int)
    parser.add_argument(
        "--enroll",
        action="store_true",
        help="obtain a lab ticket through the local control pipe",
    )
    parser.add_argument("--tunnel-byte-test", action="store_true")
    parser.add_argument("--message-test", action="store_true")
    parser.add_argument("--lab-faults", action="store_true")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.state_dir:
            config = replace(config, state_dir=args.state_dir.resolve())
        if args.port is not None:
            config = replace(config, port=args.port)
        asyncio.run(
            _run(
                config,
                enroll=args.enroll,
                tunnel_byte_test=args.tunnel_byte_test,
                message_test=args.message_test,
                lab_faults=args.lab_faults,
            )
        )
    except (OSError, ValueError, RpcError) as exc:
        parser.exit(1, f"node startup failed: {exc}\n")
