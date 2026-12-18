import os
import socket
import tomllib

import pytest

from lab.runner import ROOT, _ports_available
from lab.stand import (
    SCHEMES,
    probe_plan,
    round_passed,
    routing_graph,
    seeds_for,
    stable_window,
)


def test_port_check_releases_closed_listener_with_recent_connection():
    with socket.socket() as listener:
        if os.name == "posix":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        address = listener.getsockname()
        port = address[1]
        with pytest.raises(OSError):
            _ports_available([port])

        with socket.create_connection(address, timeout=2) as client:
            accepted, _ = listener.accept()
            with accepted:
                # Close from the server side so TIME_WAIT uses the listener's port.
                accepted.settimeout(2)
                accepted.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
                client.shutdown(socket.SHUT_WR)
                assert accepted.recv(1) == b""

    _ports_available([port])


@pytest.mark.parametrize(
    "scheme,expected",
    [
        ("star", [0]),
        ("ring", [6]),
        ("tree", [3]),
        ("multi-seed", [4, 5, 6]),
    ],
)
def test_seed_schedule_uses_only_previously_started_nodes(scheme, expected):
    assert seeds_for(scheme, 0) == [] and seeds_for(scheme, 7) == expected
    for index in range(1, 15):
        parents = seeds_for(scheme, index)
        assert 1 <= len(set(parents)) == len(parents) <= 3
        assert all(0 <= p < index for p in parents)


def test_comparison_profiles_and_probe_pairs_are_identical():
    profiles = []
    for scheme in SCHEMES:
        profile = tomllib.loads(
            (ROOT / "configs" / f"{scheme}.toml").read_text(encoding="utf-8")
        )
        assert profile["lab"].pop("scheme") == scheme
        profiles.append(profile)
    assert all(p == profiles[0] for p in profiles)
    plan = probe_plan(15, 20, 52202)
    assert plan == probe_plan(15, 20, 52202)
    assert len(set(plan[0] + plan[1])) == 40
    assert all(s != t for group in plan for s, t in group)


def test_convergence_inclusive_thresholds_and_full_window():
    assert round_passed([True] * 19 + [False])
    assert not round_passed([True] * 19)
    assert not round_passed([True] * 18 + [False] * 2)
    samples = [{"elapsed_s": i, "total": 100 if i != 4 else 110} for i in range(11)]
    assert stable_window(samples, 10)
    assert not stable_window(samples[:-1], 10)
    samples[4]["total"] = 111
    assert not stable_window(samples, 10)


def test_graph_counts_unique_contacts_of_each_node():
    ids = [i.to_bytes(32, "big").hex() for i in range(5)]
    snapshots = []
    for i, uid in enumerate(ids):
        buckets = [{"index": j, "contacts": []} for j in range(256)]
        others = [j for j in range(5) if i != j] if i == 0 else [0]
        for j in others:
            buckets[(i ^ j).bit_length() - 1]["contacts"].append({"node_id": ids[j]})
        snapshots.append(
            {"node_id": uid, "contact_count": len(others), "buckets": buckets}
        )
    graph, count = routing_graph(snapshots, ids)
    assert count == 4 and len(graph["edges"]) == 8
    assert graph["directed"]
