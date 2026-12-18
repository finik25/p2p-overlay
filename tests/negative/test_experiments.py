import json

import pytest

from lab.analytics import (
    measurements_digest,
    summarize,
    validate_comparable,
    validated_rows,
)
from lab.experiments import reanalyze


def test_reanalysis_rejects_missing_original_trial_log(tmp_path):
    archive = tmp_path / "archive"
    archive.mkdir()
    job = dict(
        run_id="r",
        trial_id="trial",
        seed=1,
        series="A",
        scheme="star",
        mode="baseline",
        config={},
        status="failed",
    )
    (archive / "manifest.json").write_text(
        json.dumps({"jobs": [job], "run_id": "r", "row_count": 1})
    )
    (archive / "raw_metrics.jsonl").write_text(
        json.dumps(job | {"scenario": "FIND_NODE", "operation_id": "q"})
    )
    with pytest.raises(ValueError, match="missing previously measured"):
        reanalyze(archive, tmp_path / "derived")


def test_nonfinite_measurements_cannot_disappear_from_statistics():
    with pytest.raises(ValueError, match="non-finite"):
        summarize(
            [{"run_id": "r", "seed": 1, "status": "failed", "lookup_ms": float("nan")}]
        )


def test_failed_cell_with_no_numeric_observation_has_a_denominator():
    row = {
        "run_id": "r",
        "seed": 1,
        "scenario": "file",
        "status": "passed",
        "goodput": 12,
    }
    failed = row | {"mode": "loss", "status": "failed", "goodput": None}
    item = next(
        r
        for r in summarize([row, failed])
        if r["metric"] == "goodput" and r["mode"] == "loss"
    )
    assert (item["attempts"], item["n"], item["missing"], item["failures"]) == (
        1,
        0,
        1,
        1,
    )
    assert all(item[key] is None for key in ("min", "max", "mean", "median", "p95"))


def test_integer_extrema_preserve_precision_and_revisions_stay_separate():
    row = {
        "run_id": "r",
        "seed": 1,
        "status": "passed",
        "source_sha256": "a",
        "elapsed_ns": 2**53 + 1,
    }
    stats = [
        r
        for r in summarize([row, row | {"source_sha256": "b"}])
        if r["metric"] == "elapsed_ns"
    ]
    assert len(stats) == 2 and all(r["max"] == 2**53 + 1 and r["n"] == 1 for r in stats)


def test_raw_digest_detects_changed_status_with_same_row_count(tmp_path):
    raw = tmp_path / "raw_metrics.jsonl"
    raw.write_text('{"run_id":"r","status":"failed"}\n', encoding="utf-8")
    manifest = {
        "run_id": "r",
        "row_count": 1,
        "raw_sha256": measurements_digest(tmp_path),
    }
    raw.write_text('{"run_id":"r","status":"passed"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="digest"):
        validated_rows(tmp_path, manifest)


def test_rejects_missing_run_identity():
    with pytest.raises(ValueError, match="run_id and integer seed"):
        summarize([{"series": "A", "latency_ms": 1}])


def test_rejects_mixing_configurations_inside_series():
    rows = [
        {
            "series": "A",
            "mode": "baseline",
            "run_id": "1",
            "seed": 1,
            "config": {"N": 15},
        },
        {
            "series": "A",
            "mode": "baseline",
            "run_id": "2",
            "seed": 2,
            "config": {"N": 12},
        },
    ]
    with pytest.raises(ValueError, match="incomparable"):
        validate_comparable(rows)
    stats = summarize(
        [row | {"status": "passed", "lookup_ms": i} for i, row in enumerate(rows)]
    )
    assert {row["config"]["N"] for row in stats} == {12, 15}
    assert all(row["n"] == 1 for row in stats)
