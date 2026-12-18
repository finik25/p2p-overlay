from lab.analytics import summarize
from lab.experiments import completed_file_trial, lookup_rows
from lab.file_scenario import paired_workload


def test_stats_are_exact_and_keep_failed_samples():
    rows = [
        {
            "run_id": "a",
            "seed": 1,
            "series": "A",
            "scenario": "lookup",
            "mode": "base",
            "config": {"N": 15},
            "status": "passed",
            "latency_ms": value,
        }
        for value in (1, 2, 3, 4)
    ]
    rows.append(
        {**rows[0], "run_id": "b", "seed": 2, "status": "failed", "latency_ms": 100}
    )
    item = next(row for row in summarize(rows) if row["metric"] == "latency_ms")
    assert item["n"] == 5 and item["failures"] == 1
    assert (item["min"], item["max"], item["median"], item["mean"], item["p95"]) == (
        1,
        100,
        3,
        22,
        None,
    )


def test_p95_threshold_and_workload_pairing():
    rows = [
        {"run_id": "r", "seed": 1, "status": "passed", "latency_ms": i}
        for i in range(1, 21)
    ]
    assert (
        next(row for row in summarize(rows) if row["metric"] == "latency_ms")["p95"]
        == 19
    )
    expected = {
        (size, fault)
        for size in (1024, 49152, 49169)
        for fault in ("none", "begin", "block", "end")
    }
    for repetition in range(5):
        workload = paired_workload(repetition)
        assert len(workload) == 12 and set(workload) == expected


def test_find_value_uses_record_outcome_and_keeps_source_target_and_status():
    event = {
        "event": "lookup_finished",
        "lookup_id": "v",
        "operation": "find_value",
        "found": False,
        "initiator_id": "a",
        "target_id": "b",
        "elapsed_ms": 8,
        "rpc_count": 3,
        "iteration_count": 2,
        "time": "2026-01-01T10:00",
    }
    context = {"run_id": "r", "scheme": "star", "mode": "baseline", "fault": "holder"}
    value, node = lookup_rows(
        [
            event,
            {"event": "record_lookup", "lookup_id": "v", "outcome": "found"},
            event | {"operation": "find_node", "lookup_id": "n"},
        ],
        context,
        stopped="2026-01-01T09:00",
    )
    assert value["status"] == "passed" and node["status"] == "failed"
    assert (
        value["source_id"],
        value["target_id"],
        value["fault"],
        value["iterations"],
    ) == ("a", "b", "holder", 2)


def test_interrupted_and_nearest_searches_keep_distinct_denominators():
    start = dict(
        event="lookup_started",
        operation="replicas",
        lookup_id="a",
        initiator_id="src",
        target_id="key",
        time="09:00",
    )
    finish = start | dict(
        event="lookup_finished",
        status="exhausted",
        closest=["p"],
        found=False,
        elapsed_ms=11,
        rpc_count=3,
        iteration_count=1,
    )
    rows = list(
        lookup_rows(
            [start, finish, start | {"lookup_id": "b"}], {"run_id": "r", "seed": 1}
        )
    )
    assert [r["status"] for r in rows] == ["passed", "failed"]
    assert rows[-1]["reason"] == "missing_lookup_finished"
    stats = next(s for s in summarize(rows) if s["metric"] == "lookup_ms")
    assert (stats["n"], stats["missing"], stats["attempts"], stats["failures"]) == (
        1,
        1,
        2,
        1,
    )


def test_relay_trial_does_not_skip_file_series_with_same_seed():
    job = dict(
        series="C",
        mode="baseline",
        seed=1,
        trial_id="relay",
        status="passed",
        fault="relay",
    )
    jobs = [job]
    rows = [{"trial_id": "relay", "scenario": "recovery"}]
    assert not completed_file_trial(jobs, rows, 1, "C", "baseline")
    jobs.append(job | {"trial_id": "files", "fault": None})
    rows.extend({"trial_id": "files", "scenario": s} for s in ("file", "text_session"))
    assert completed_file_trial(jobs, rows, 1, "C", "baseline")
