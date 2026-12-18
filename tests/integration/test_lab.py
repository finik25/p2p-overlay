import json

import pytest

from lab.runner import _contact_ids
from lab.stand import SCHEMES, run_series, seeds_for


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("scheme", SCHEMES)
def test_full_size_cold_stand_and_seed_failure(tmp_path, free_listener_range, scheme):
    directory = run_series(
        scheme,
        "seed",
        tmp_path / "results",
        tmp_path / "state",
        free_listener_range(15),
    )
    summary = read(directory / "summary.json")
    assert summary["status"] == "passed"
    run = directory / summary["attempts"][-1]["path"]
    m = read(run / "manifest.json")
    nodes = m["start_order"]
    ids = [n["node_id"] for n in nodes]
    assert (m["N"], m["k"], m["ALPHA"], m["R"]) == (15, 3, 3, 3)
    assert (
        len(set(ids))
        == len({n["port"] for n in nodes})
        == len({n["pid"] for n in nodes})
        == 15
    )
    for i, node in enumerate(nodes):
        assert node["seeds"] == [ids[p] for p in seeds_for(scheme, i)]
    evidence = read(run / "readiness.json")
    assert all(
        len(r) == 20 and sum(p["found"] for p in r) >= 19
        for r in evidence["rounds"][-2:]
    )
    window = evidence["windows"][-1]
    assert window[-1]["elapsed_s"] - window[0]["elapsed_s"] >= 10
    assert (
        max(s["total"] for s in window) - min(s["total"] for s in window)
        <= window[0]["total"] * 0.10
    )
    snaps = read(run / "routing-ready.json")
    assert len(snaps) == 15 and all(len(s["buckets"]) == 256 for s in snaps)
    assert sum(len(_contact_ids(s)) < 14 for s in snaps) == m["incomplete"] >= 12
    graphs = {p.stem: read(p) for p in (run / "graphs").glob("*.json")}
    assert len(graphs["underlay"]["edges"]) == 105
    assert len(graphs["bootstrap"]["edges"]) == sum(len(n["seeds"]) for n in nodes)
    assert len(graphs["dht-overlay"]["edges"]) == sum(s["contact_count"] for s in snaps)
    assert len(graphs["tunnel-route"]["edges"]) >= 4
    reserved = {
        (ids[s], ids[t]) for batch in read(run / "probe-plan.json") for s, t in batch
    }
    lookups = [
        json.loads(line) for line in (run / "lookups.jsonl").read_text().splitlines()
    ]
    controls = [
        r for r in lookups if r["phase"] == "control" and r["confirmed_multihop"]
    ]
    assert len({(r["initiator_id"], r["target_id"]) for r in controls} - reserved) == 30
    for row in controls:
        assert not row["target_known_before"]
        assert row["target_id"] not in _contact_ids(read(run / row["initial_snapshot"]))
        assert any(
            a["peer_id"] == row["intermediate_id"]
            and a["outcome"] == "ok"
            and row["target_id"] in a["referrals"]
            for it in row["iterations"]
            for a in it["attempts"]
        )
    fault = m["injection"]
    assert (
        fault["victim"] == ids[0]
        and fault["find_node"]["multihop"]
        and fault["find_value"]["rpc_count"] > 0
    )
    assert (
        fault["reader"] not in fault["publication"]["replication"]["acknowledgements"]
    )
    assert m["cleanup_ok"] and sum(c != 0 for c in m["exit_codes"]) == 1
    assert not list(directory.rglob("*.pem")) and not list(directory.rglob("*.sqlite"))
