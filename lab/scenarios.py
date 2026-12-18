"""Reproduce the I05 duplex tunnel and relay-failure scenario on loopback."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256, shake_256
import json
from pathlib import Path
import shutil
from time import monotonic, sleep
from uuid import uuid4

from overlay.config import load_config, load_profile
from .runner import (
    ROOT,
    ChildNode,
    RunAuthority,
    close_children,
    _contact_ids,
    _control,
    _control_lookups,
    _node_config,
    _settle,
    _snapshot,
    _source_digest,
    _write_json,
)


def _events(child: ChildNode) -> list[dict]:
    return [
        json.loads(line)
        for line in (child.config.state_dir / "events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]


def _exchange(origin: ChildNode, destination: ChildNode, tunnel_id: str) -> dict:
    length = 98_317
    endpoints = ((origin, "origin"), (destination, "destination"))
    for child, label in endpoints:
        child.send(
            id=label,
            command="tunnel_exchange",
            tunnel_id=tunnel_id,
            size=length,
            label=label,
        )
    results = [child.receive() for child, _ in endpoints]
    for response, (_, label), (_, remote) in zip(
        results, endpoints, reversed(endpoints), strict=True
    ):
        expected = sha256(shake_256(remote.encode()).digest(length)).hexdigest()
        if response != {
            "id": label,
            "status": "ok",
            "received": length,
            "sha256": expected,
        }:
            raise RuntimeError(f"tunnel exchange failed at {label}: {response}")
    return {
        "tunnel_id": tunnel_id,
        "bytes_each_direction": length,
        "endpoints": results,
    }


def _replacement(origin: ChildNode, old: str) -> dict:
    deadline = monotonic() + 24
    while monotonic() < deadline:
        state = _control(origin, "tunnel_state")["tunnels"]
        for circuit in state["circuits"]:
            if (
                circuit["index"] == 0
                and circuit["state"] == "ACTIVE"
                and circuit["tunnel_id"] != old
            ):
                return circuit
        sleep(0.1)
    raise RuntimeError("no rebuilt tunnel reached ACTIVE")


def _check_path(nodes: dict[str, ChildNode], circuit: dict, size: int) -> None:
    route = circuit["route"]
    if len(route) < 5 or len(route) != len(set(route)):
        raise RuntimeError("invalid active route")
    deadline = monotonic() + 3
    expected = {
        (index, direction): 2 * size
        for index in range(1, len(route) - 1)
        for direction in ("received", "forwarded")
    }
    while monotonic() < deadline:
        totals = dict.fromkeys(expected, 0)
        for index, node_id in enumerate(route[1:-1], 1):
            for row in _events(nodes[node_id]):
                if (
                    row["event"] == "tunnel_data"
                    and row["tunnel_id"] == circuit["tunnel_id"]
                ):
                    totals[index, row["direction"]] += row["size"]
        if totals == expected:
            return
        sleep(0.05)
    raise RuntimeError(f"incomplete duplex forwarding: {totals}")


def _wait_event(child, offset, event, **expected):
    deadline = monotonic() + 5
    with (child.config.state_dir / "events.jsonl").open("rb") as stream:
        stream.seek(offset)
        while monotonic() < deadline:
            start = stream.tell()
            line = stream.readline()
            if not line.endswith(b"\n"):
                stream.seek(start)
                sleep(0.005)
                continue
            row = json.loads(line)
            if row["event"] == event and all(
                row.get(key) == value for key, value in expected.items()
            ):
                return row
    raise RuntimeError(f"did not observe {event} before injection")


def _stop_victim(node):
    started = monotonic()
    timestamp = datetime.now(timezone.utc).isoformat()
    node.terminate_enrolled()
    return {
        "pid": node.enrolled_pid,
        "port": node.config.port,
        "utc": timestamp,
    }, started


def record_fault(kind, directory, children, ready):
    nodes = {
        peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
    }
    publication = _control(children[-1], "publish_record")
    holders = publication["replication"]["acknowledgements"]
    if len(set(holders)) != 3:
        raise RuntimeError("expected three distinct confirmed holders")
    victim = (
        ready[0]["node_id"]
        if kind == "seed"
        else next(h for h in holders if nodes[h] is not children[-1])
    )
    reader = next(
        uid for uid in nodes if uid not in {*holders, victim, ready[-1]["node_id"]}
    )
    baseline = None
    if kind == "holder" or kind == "seed":
        baseline = _control(nodes[reader], "get_record", key=publication["key"])[
            "record"
        ]
        if baseline != publication["record"]:
            raise RuntimeError(
                "baseline FIND_VALUE did not return the published version"
            )
    stop, started = _stop_victim(nodes[victim])
    value = _control(nodes[reader], "get_record", key=publication["key"])["record"]
    read_ms = (monotonic() - started) * 1000
    trace = next(
        row
        for row in reversed(_events(nodes[reader]))
        if row["event"] == "record_lookup" and row["key"] == publication["key"]
    )
    if value != publication["record"] or not trace["rpc_count"]:
        raise RuntimeError("remote FIND_VALUE did not recover the published version")
    result = {
        "type": kind,
        "victim": victim,
        "stop": stop,
        "publication": publication,
        "reader": reader,
        "find_value": trace,
        "recovered_record": value,
        "baseline_record": baseline,
        "recovery_ms": read_ms,
    }
    if kind == "seed":
        result["find_node"] = _control_lookups(
            directory, children[1:], ready[1:], 1, 52202, "without_seed"
        )
        if not result["find_node"]["multihop"]:
            raise RuntimeError("no intermediate FIND_NODE after seed stop")
    return result


def candidate_fault(children, ready):
    nodes = {
        peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
    }
    tables = {uid: _contact_ids(_snapshot(child)) for uid, child in nodes.items()}
    # Pick a first-wave candidate with another observed path to an unknown target.
    # The source receives only the ID of the target.
    for source, contacts in tables.items():
        for target in sorted(nodes.keys() - contacts - {source}):
            nearest = sorted(contacts, key=lambda uid: int(uid, 16) ^ int(target, 16))[
                :3
            ]
            alternate = next((uid for uid in nearest if target in tables[uid]), None)
            if alternate is not None and len(nearest) >= 2:
                victim = next(uid for uid in nearest if uid != alternate)
                child = nodes[victim]
                offset = (child.config.state_dir / "events.jsonl").stat().st_size
                _control(child, "hold_lookup_reply", source_id=source, target_id=target)
                nodes[source].send(
                    id="candidate-fault", command="lookup_node", target_id=target
                )
                held = _wait_event(
                    child,
                    offset,
                    "lookup_reply_held",
                    source_id=source,
                    target_id=target,
                )
                stop, started = _stop_victim(child)
                reply = nodes[source].receive()
                if reply.get("id") != "candidate-fault" or reply.get("status") != "ok":
                    raise RuntimeError("candidate lookup did not complete")
                lookup = reply["lookup"]
                failed = [
                    a
                    for it in lookup["iterations"]
                    for a in it["attempts"]
                    if a["peer_id"] == victim and a["outcome"] != "ok"
                ]
                if not failed or not lookup["found"] or lookup["target_id"] != target:
                    raise RuntimeError(
                        "candidate loss not confirmed in completed lookup"
                    )
                return {
                    "type": "candidate",
                    "victim": victim,
                    "stop": stop,
                    "held": held,
                    "lookup": lookup,
                    "recovery_ms": (monotonic() - started) * 1000,
                }
    raise RuntimeError("no unknown target with two first-wave candidates")


def interrupt_delivery(origin, receiver, victim, circuit, *, text, message_id=None):
    origin_log = origin.config.state_dir / "events.jsonl"
    origin_offset = origin_log.stat().st_size
    offset = (receiver.config.state_dir / "events.jsonl").stat().st_size
    _control(receiver, "hold_next_ack")
    fields = {"message_id": message_id} if message_id is not None else {}
    origin.send(
        id="relay-fault",
        command="send_via_tunnel",
        tunnel_id=circuit["tunnel_id"],
        text=text,
        **fields,
    )
    original = circuit["tunnel_id"]
    held = _wait_event(receiver, offset, "ack_held", tunnel_id=original)
    stop, started = _stop_victim(victim)
    _wait_event(
        origin, origin_offset, "tunnel_state", tunnel_id=original, state="DEGRADED"
    )
    observed_detection_ms = (monotonic() - started) * 1000
    reply = origin.receive()
    if reply.get("id") != "relay-fault" or reply.get("status") != "ok":
        raise RuntimeError("relay recovery did not produce an application ACK")
    delivery = reply["delivery"]
    elapsed = (monotonic() - started) * 1000
    events = _events(origin)
    rebuilt = next(
        row
        for row in events
        if row["event"] == "tunnel_state"
        and row["tunnel_id"] == delivery["tunnel_id"]
        and row["state"] == "ACTIVE"
    )
    changed = next(
        row
        for row in events
        if row["event"] == "tunnel_rebuilt"
        and row["tunnel_id"] == original
        and row["replacement_id"] == delivery["tunnel_id"]
    )
    victim_id = next(
        row["public_node_id"]
        for row in _events(victim)
        if row["event"] == "identity_ready"
    )
    states = [
        row
        for row in events
        if row["event"] == "tunnel_state" and row["tunnel_id"] == original
    ]
    history = _control(receiver, "message_history")["history"]["incoming"]
    if (
        delivery["status"] != "duplicate"
        or delivery["attempt"] < 2
        or (message_id is not None and delivery["message_id"] != message_id)
        or victim_id not in circuit["route"][1:-1]
        or victim_id in rebuilt["route"]
        or delivery["tunnel_id"] == original
        or [row["state"] for row in states[-3:]] != ["DEGRADED", "CLOSING", "DEAD"]
        or sum(
            row["message_id"] == delivery["message_id"]
            and row["sender_id"] == circuit["route"][0]
            and row["text"] == text
            for row in history
        )
        != 1
    ):
        raise RuntimeError(
            "relay loss did not yield a fresh path and one committed message"
        )
    return {
        "type": "relay",
        "victim": victim_id,
        "stop": stop,
        "held": held,
        "recovery_ms": elapsed,
        "observed_detection_ms": observed_detection_ms,
        "delivery": delivery,
        "replacement": rebuilt,
        "states": states,
        "rebuild": changed,
    }


def transfer_on_path(children, ready, *, interrupt):
    nodes = {
        peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
    }
    origin = children[-1]
    # Choose a reachable destination from the origin's own snapshot.
    destination = sorted(_contact_ids(_snapshot(origin)))[0]
    receiver = nodes[destination]
    circuit = _control(origin, "build_tunnel", destination=destination)["tunnel"]
    path = circuit["route"]
    if len(path) < 5 or len(set(path)) != len(path):
        raise RuntimeError("invalid active path")
    failure = None
    if interrupt:
        failure = interrupt_delivery(
            origin, receiver, nodes[path[2]], circuit, text="I07"
        )
    else:
        delivery = _control(
            origin, "send_via_tunnel", tunnel_id=circuit["tunnel_id"], text="I07"
        )["delivery"]
        if (
            delivery["status"] != "delivered"
            or delivery["tunnel_id"] != circuit["tunnel_id"]
        ):
            raise RuntimeError("unconfirmed initial path")
    edges = []
    for source, target in zip(path, path[1:]):
        received = sum(
            row["size"]
            for row in _events(nodes[target])
            if row["event"] == "tunnel_data"
            and row["direction"] == "received"
            and row["peer_id"] == source
            and row["tunnel_id"] == circuit["tunnel_id"]
        )
        if not received:
            raise RuntimeError("missing observed tunnel edge")
        edges.append({"source": source, "target": target, "received_bytes": received})
    return {
        "directed": True,
        "nodes": path,
        "edges": edges,
        "tunnel_id": circuit["tunnel_id"],
    }, failure


def run_tunnel_scenario(
    results_root: Path,
    state_root: Path,
    base_port: int,
    *,
    impair_relay: bool = False,
) -> tuple[Path, dict]:
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-tunnel-"
        + uuid4().hex[:8]
    )
    directory, state = (
        (results_root / run_id).resolve(),
        (state_root / run_id).resolve(),
    )
    if state.is_relative_to(directory) or directory.is_relative_to(state):
        raise ValueError("state and result directories must be separate")
    for name in ("configs", "logs"):
        (directory / name).mkdir(parents=True)
    manifest = {
        "run_id": run_id,
        "scenario": "I05 duplex tunnel",
        "N": 7,
        "source_sha256": _source_digest(),
        "status": "failed",
    }
    authority = RunAuthority()
    children, ready = [], []
    victim = None
    impairment = (
        {
            "enabled": True,
            "delay_ms": 1,
            "jitter_ms": 0,
            "drop_rate": 0.0,
            "virtual_segment_bytes": 1200,
            "retry_delay_ms": 1,
            "max_attempts": 3,
            "seed": 991,
        }
        if impair_relay
        else None
    )
    try:
        for index in range(manifest["N"]):
            label = f"node-{index}"
            path = _node_config(
                directory / "configs",
                state / label,
                index,
                base_port + index,
                ready[-1] if ready else None,
                security=authority.config,
                transport_impairment=impairment,
            )
            with path.open("a", encoding="utf-8") as stream:
                stream.write("\n[tunnel]\nheartbeat_s = 1\n")
            child = ChildNode(
                path,
                load_config(path),
                directory / "logs" / f"{label}.stderr.log",
                test_mode=("--tunnel-byte-test", "--lab-faults")
                if impair_relay
                else "--tunnel-byte-test",
            )
            children.append(child)
            ready.append(child.receive_ready(authority))
        del authority
        manifest["nodes"] = ready
        _settle(children)
        nodes = {
            peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
        }
        origin, destination = children[0], children[-1]
        initial = _control(origin, "build_tunnel", destination=ready[-1]["node_id"])[
            "tunnel"
        ]
        manifest["initial"] = initial
        initial_id = initial["tunnel_id"]
        before = _exchange(origin, destination, initial_id)
        manifest["before"] = before
        _check_path(nodes, initial, before["bytes_each_direction"])

        until = monotonic() + 5
        while not any(
            row["event"] == "tunnel_probe_ok" and row["tunnel_id"] == initial_id
            for row in _events(origin)
        ):
            if monotonic() >= until:
                raise RuntimeError("probe did not traverse initial tunnel")
            sleep(0.05)
        # Only the PID enrolled by this scenario for the selected relay is stopped.
        failed_id = initial["route"][2]
        failure_time = monotonic()
        if impair_relay:
            settings = {"drop_rate": 0.999999, "max_attempts": 1, "retry_delay_ms": 0}
            _control(nodes[failed_id], "set_impairment", settings=settings)
            manifest["injected_failure"] = {
                "type": "extreme_outbound_loss",
                "node_id": failed_id,
                "settings": settings,
                "utc": datetime.now(timezone.utc).isoformat(),
            }
        else:
            victim = nodes[failed_id]
            failed_pid = next(
                peer["pid"] for peer in ready if peer["node_id"] == failed_id
            )
            if victim.process.poll() is not None:
                raise RuntimeError("selected relay stopped before failure injection")
            victim.terminate_enrolled()
            manifest["injected_failure"] = {
                "pid": failed_pid,
                "node_id": failed_id,
                "utc": datetime.now(timezone.utc).isoformat(),
            }
        replacement = _replacement(origin, initial_id)
        manifest["replacement"] = replacement
        manifest["recovery_ms"] = (monotonic() - failure_time) * 1000
        if (
            failed_id in replacement["route"]
            or replacement["route"] == initial["route"]
        ):
            raise RuntimeError("replacement reused the failed path")
        after = _exchange(origin, destination, replacement["tunnel_id"])
        manifest["after"] = after
        _check_path(nodes, replacement, after["bytes_each_direction"])
        _control(origin, "close_tunnel", tunnel_id=replacement["tunnel_id"])
        states = [
            row["state"]
            for row in _events(origin)
            if row["event"] == "tunnel_state" and row["tunnel_id"] == initial_id
        ]
        if states != ["BUILDING", "ACTIVE", "DEGRADED", "CLOSING", "DEAD"]:
            raise RuntimeError(f"unexpected origin state history: {states}")
        manifest["initial_states"] = states
        if impair_relay:
            relay_events = _events(nodes[failed_id])
            manifest["impairment_events"] = {
                "drops": sum(row["event"] == "impairment_drop" for row in relay_events),
                "exhausted": sum(
                    row["event"] == "impairment_exhausted" for row in relay_events
                ),
                "model_updates": sum(
                    row["event"] == "impairment_model_update" for row in relay_events
                ),
            }
            if (
                not manifest["impairment_events"]["drops"]
                or not manifest["impairment_events"]["exhausted"]
            ):
                raise RuntimeError(
                    "extreme relay loss was not observed in transport metrics"
                )
    finally:
        close_children(children)
        for child in children:
            log = child.config.state_dir / "events.jsonl"
            if log.exists():
                shutil.copyfile(
                    log, directory / "logs" / f"{child.config.state_dir.name}.jsonl"
                )
        manifest["exit_codes"] = [child.process.returncode for child in children]
        _write_json(directory / "manifest.json", manifest)
    if any(child.process.returncode for child in children if child is not victim):
        raise RuntimeError("surviving node shutdown failed")
    manifest["status"] = "passed"
    _write_json(directory / "manifest.json", manifest)
    return directory, manifest


def run_impairment_comparison(
    results_root: Path, state_root: Path, base_port: int
) -> tuple[Path, dict]:
    """Run the same seven-node DHT/message/file profile in three transport modes."""
    from .file_scenario import run_files

    configured = load_profile(ROOT / "configs" / "impairment.toml")["transport"][
        "impairment"
    ]
    variants = {
        "baseline": None,
        "delay_only": {**configured, "drop_rate": 0.0},
        "loss_only": {**configured, "delay_ms": 0, "jitter_ms": 0},
    }
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-I09-"
        + uuid4().hex[:8]
    )
    summary_dir = (results_root / run_id).resolve()
    summary_state = (state_root / run_id).resolve()
    if summary_dir.is_relative_to(summary_state) or summary_state.is_relative_to(
        summary_dir
    ):
        raise ValueError("state and result directories must be separate")
    summary_dir.mkdir(parents=True)
    summary = {
        "run_id": run_id,
        "scenario": "I09 impairment comparison",
        "status": "failed",
        "variants": {},
    }
    try:
        for offset, (mode, model) in enumerate(variants.items()):
            path = run_files(
                results_root,
                state_root,
                base_port + offset * 7,
                enabled=True,
                impairment=model,
                mode=mode,
            )
            with (path / "manifest.json").open("r", encoding="utf-8") as stream:
                evidence = json.load(stream)
            if evidence["status"] != "passed":
                raise RuntimeError(f"I09 {mode} run failed")
            summary["variants"][mode] = {
                "manifest": path.relative_to(results_root.resolve()).as_posix(),
                "impairment": evidence["impairment"],
                "dht": evidence["dht"],
                "text_status": evidence["text"]["status"],
                "file_samples": evidence["samples"],
            }
            if mode == "delay_only" and not evidence["impairment"]["delay_event_count"]:
                raise RuntimeError("delay-only run emitted no delay measurements")
            if mode == "loss_only" and not evidence["impairment"]["drop_count"]:
                raise RuntimeError("loss-only run emitted no dropped attempts")
        summary["status"] = "passed"
    finally:
        _write_json(summary_dir / "summary.json", summary)
    return summary_dir, summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--base-port", type=int, default=9401)
    args = parser.parse_args()
    directory, result = run_tunnel_scenario(args.results, args.state, args.base_port)
    print(
        f"{result['before']['bytes_each_direction']} bytes each way, before and after relay failure: {directory}"
    )


if __name__ == "__main__":
    main()
