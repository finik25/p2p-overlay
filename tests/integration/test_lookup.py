import json
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def ids(snapshot):
    return {
        entry["node_id"]
        for bucket in snapshot["buckets"]
        for entry in bucket["contacts"]
    }


@pytest.mark.parametrize("scheme", ["star", "ring"])
def test_t2_10_to_t2_14_local_pilot_and_seed_failure(
    tmp_path, scheme, free_listener_range
):
    base = free_listener_range(15)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "lab.runner",
            "--pilot",
            scheme,
            "--base-port",
            str(base),
            "--results",
            str(tmp_path / "results"),
            "--state",
            str(tmp_path / "state"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert result.returncode == 0, result.stderr
    (manifest_path,) = (tmp_path / "results").glob("*/manifest.json")
    directory = manifest_path.parent
    manifest = read_json(manifest_path)
    assert manifest["status"] == "passed"
    assert manifest["tls_version"] == "TLSv1.3"
    order = manifest["start_order"]
    assert len({peer["pid"] for peer in order}) == 15
    assert len({peer["node_id"] for peer in order}) == 15
    assert order[0]["seed_id"] is None
    for index, peer in enumerate(order[1:], 1):
        parent = order[0 if scheme == "star" else index - 1]
        assert peer["seed_id"] == parent["node_id"]
        log = directory / "logs" / f"pilot-{index + 1:02}.jsonl"
        events = [
            json.loads(row) for row in log.read_text(encoding="utf-8").splitlines()
        ]
        (bootstrap,) = [
            event for event in events if event["event"] == "bootstrap_completed"
        ]
        assert bootstrap["seed_ids"] == [parent["node_id"]]
        (seed_rpc,) = [
            event
            for event in events
            if event["event"] == "lookup_finished"
            and event["lookup_id"] == bootstrap["self_lookup_id"]
        ]
        assert seed_rpc["target_id"] == peer["node_id"] and seed_rpc["rpc_count"] >= 1
    assert manifest["exit_codes"] == [0] * 15
    before = read_json(directory / "routing-before.json")
    after = read_json(directory / "routing-after.json")
    seed_id = order[0]["node_id"]
    assert len(before) == 15 and len(after) == 14
    assert seed_id not in {snapshot["node_id"] for snapshot in after}

    for snapshot in before + after:
        assert len(snapshot["buckets"]) == 256
        assert snapshot["node_id"] not in ids(snapshot)
        assert len(ids(snapshot)) == snapshot["contact_count"]
        assert all(len(bucket["contacts"]) <= 3 for bucket in snapshot["buckets"])

    searches = [
        json.loads(row)
        for row in (directory / "lookups.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    normal = [
        row
        for row in searches
        if row["confirmed_multihop"] and row["phase"] == "normal"
    ]
    after_stop = [
        row
        for row in searches
        if row["confirmed_multihop"] and row["phase"] == "without_seed"
    ]
    assert len(normal) >= 10 and after_stop
    for row in normal + after_stop:
        assert not row["target_known_before"]
        assert row["target_id"] not in ids(
            read_json(directory / row["initial_snapshot"])
        )
        assert row["iteration_count"] >= 2
        assert (
            sum(len(round_["attempts"]) for round_ in row["iterations"])
            == row["rpc_count"]
        )
        assert all(1 <= len(round_["attempts"]) <= 3 for round_ in row["iterations"])
        assert any(
            row["target_id"] in attempt["referrals"]
            for round_ in row["iterations"]
            for attempt in round_["attempts"]
            if attempt["peer_id"] == row["intermediate_id"]
        )
    for row in after_stop:
        assert row["initiator_id"] != seed_id and row["target_id"] != seed_id
        assert row["intermediate_id"] != seed_id

    # FIND_NODE response ordering and identity, as well as PING/PONG RPC
    # correlation, are checked by the real client while producing the traces.
    assert not list(directory.rglob("*.pem"))
