from contextlib import closing
import json
from pathlib import Path
import sqlite3
from time import time_ns

from lab.runner import ChildNode, _control, _node_config, _settle
from overlay.config import load_config
from overlay.dht.records import record_from_json, validate_record
from overlay.dht.routing import xor_distance


def _has_body(path: Path, key: bytes) -> bool:
    with closing(sqlite3.connect(path)) as database:
        return (
            database.execute("SELECT 1 FROM bodies WHERE key = ?", (key,)).fetchone()
            is not None
        )


def test_three_replicas_read_after_holder_failure_and_publish_to_replacement(
    tmp_path,
    run_authority,
    free_listener_range,
):
    children, ready = [], []
    base = free_listener_range(5)
    try:
        for index, port in enumerate(range(base, base + 5)):
            path = _node_config(
                tmp_path,
                tmp_path / f"state-{index}",
                index,
                port,
                ready[index - 1] if index else None,
                security=run_authority.config,
            )
            child = ChildNode(path, load_config(path), tmp_path / f"stderr-{index}.log")
            children.append(child)
            ready.append(child.receive_ready(run_authority))
        _settle(children)
        nodes = {
            peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
        }
        owner = children[-1]
        publication = _control(owner, "publish_record")
        key = bytes.fromhex(publication["key"])
        ack = publication["replication"]["acknowledgements"]
        assert publication["replication"]["success"] and len(set(ack)) == 3
        assert (
            ack
            == sorted(nodes, key=lambda uid: xor_distance(bytes.fromhex(uid), key))[:3]
        )
        assert {
            uid
            for uid, child in nodes.items()
            if _has_body(child.config.state_dir / "dht.sqlite", key)
        } == set(ack)

        stopped = next(uid for uid in ack if nodes[uid] is not owner)
        stopped_process = nodes.pop(stopped)
        stopped_process.close()
        assert stopped_process.process.returncode == 0
        reader = next(
            child
            for uid, child in nodes.items()
            if uid not in ack and child is not owner
        )
        reply = _control(reader, "get_record", key=key.hex())
        assert reply["record"] == publication["record"]
        validate_record(key, record_from_json(reply["record"]), time_ns() // 1_000_000)
        first_lookup = next(
            row
            for row in map(
                json.loads,
                (reader.config.state_dir / "events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines(),
            )
            if row["event"] == "record_lookup"
        )
        assert not first_lookup["local_match"]
        assert set(first_lookup["replica_ids"]) and set(
            first_lookup["replica_ids"]
        ) <= (set(ack) - {stopped})

        renewed = _control(owner, "publish_record")
        new_ack = renewed["replication"]["acknowledgements"]
        assert (
            renewed["record"]["sequence_number"]
            == publication["record"]["sequence_number"] + 1
        )
        assert len(new_ack) == 3 and stopped not in new_ack and set(new_ack) - set(ack)
        latest = _control(reader, "get_record", key=key.hex())
        assert latest["record"] == renewed["record"]
        events = (
            (reader.config.state_dir / "events.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        assert any(
            row["rpc_count"] > 0
            for row in map(json.loads, events)
            if row["event"] == "record_lookup"
        )
    finally:
        for child in children:
            child.close()
