import csv
import json

import pytest

from lab.analytics import generate_charts, rebuild, write_artifacts


def test_writes_raw_aggregates_csv_json_and_png(tmp_path):
    rows = [
        {
            "run_id": "r1",
            "seed": 5,
            "series": "A",
            "scenario": "bootstrap",
            "scheme": "star",
            "status": "passed",
            "config": {"N": 15},
            "convergence_s": 1.2,
            "lookup_ms": 7.0,
            "rpc_count": 4,
            "goodput_bytes_s": 200.0,
            "recovery_ms": 50.0,
        },
        {
            "run_id": "r2",
            "seed": 6,
            "series": "A",
            "scenario": "bootstrap",
            "scheme": "star",
            "status": "failed",
            "config": {"N": 15},
            "convergence_s": 2.0,
            "lookup_ms": 10.0,
            "rpc_count": 5,
            "goodput_bytes_s": 180.0,
            "recovery_ms": 60.0,
        },
    ]
    for scheme in ("star", "ring", "tree", "multi-seed"):
        rows.append(
            rows[0]
            | {
                "scenario": "FIND_NODE",
                "scheme": scheme,
                "phase": "control",
                "source_id": "a",
                "target_id": "b",
                "iterations": 2,
            }
        )
    stats = write_artifacts(tmp_path, rows)
    charts = generate_charts(tmp_path, rows)
    assert len((tmp_path / "raw_metrics.jsonl").read_text().splitlines()) == 6
    with (tmp_path / "raw_metrics.csv").open(encoding="utf-8", newline="") as stream:
        assert len(list(csv.DictReader(stream))) == 6
    with (tmp_path / "dht_lookups.csv").open(encoding="utf-8", newline="") as stream:
        assert {row["scheme"] for row in csv.DictReader(stream)} == {
            "star",
            "ring",
            "tree",
            "multi-seed",
        }
    assert len(json.loads((tmp_path / "summary_stats.json").read_text())) == len(stats)
    assert charts and all(path.stat().st_size > 1000 for path in charts)
    assert (
        (tmp_path / "charts/find_node_latency.png").read_bytes().startswith(b"\x89PNG")
    )
    with pytest.raises(FileNotFoundError):
        rebuild(tmp_path, tmp_path / "derived")
    (tmp_path / "manifest.json").write_text(
        json.dumps({"run_id": "r1", "row_count": 6})
    )
    with pytest.raises(ValueError, match="match manifest"):
        rebuild(tmp_path, tmp_path / "derived")
    rows[1]["run_id"] = "r1"
    write_artifacts(tmp_path, rows)
    raw = (tmp_path / "raw_metrics.jsonl").read_bytes()
    rebuild(tmp_path, tmp_path / "derived")
    assert (tmp_path / "raw_metrics.jsonl").read_bytes() == raw
    assert (tmp_path / "derived/summary_stats.csv").read_bytes() == (
        tmp_path / "summary_stats.csv"
    ).read_bytes()
