"""Reproducible aggregation and plotting for experiment JSONL measurements."""

import csv
from hashlib import file_digest
import json
import math
from pathlib import Path
from statistics import mean, median
from typing import Iterable


GROUP_FIELDS = (
    "series",
    "scenario",
    "mode",
    "scheme",
    "fault",
    "file_size",
    "phase",
    "purpose",
    "source_sha256",
    "config",
)
RESERVED = {"run_id", "seed", "node_id", "route", "status", *GROUP_FIELDS}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSONL row {number}") from exc
            if type(row) is not dict:
                raise ValueError(f"invalid JSONL row {number}")
            rows.append(row)
    return rows


def measurements_digest(directory: Path) -> str:
    with (directory / "raw_metrics.jsonl").open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def validated_rows(directory: Path, manifest: dict) -> list[dict]:
    if (
        "raw_sha256" in manifest
        and measurements_digest(directory) != manifest["raw_sha256"]
    ):
        raise ValueError("raw measurements do not match manifest digest")
    rows = load_jsonl(directory / "raw_metrics.jsonl")
    if len(rows) != manifest["row_count"] or any(
        row["run_id"] != manifest["run_id"] for row in rows
    ):
        raise ValueError("raw measurements do not match manifest")
    return rows


def _group_key(row: dict) -> tuple:
    return tuple(
        _canonical(row.get(field)) if field == "config" else row.get(field)
        for field in GROUP_FIELDS
    )


def summarize(rows: Iterable[dict]) -> list[dict]:
    rows = list(rows)
    groups: dict[tuple, list[dict]] = {}
    metric_names = {}
    for row in rows:
        if type(row.get("run_id")) is not str or type(row.get("seed")) is not int:
            raise ValueError("each measurement requires run_id and integer seed")
        if row.get("status") not in {"passed", "failed"}:
            raise ValueError("missing or invalid measurement status")
        groups.setdefault(_group_key(row), []).append(row)
        names = metric_names.setdefault(row.get("scenario"), set())
        names.update(
            name
            for name, value in row.items()
            if name not in RESERVED and type(value) in (float, int)
        )
    result = []
    for key, samples in sorted(
        groups.items(), key=lambda item: tuple(str(v) for v in item[0])
    ):
        descriptor = dict(zip(GROUP_FIELDS, key, strict=True))
        if descriptor.get("config") is not None:
            descriptor["config"] = json.loads(descriptor["config"])
        failures = sum(row.get("status") != "passed" for row in samples)
        numeric: dict[str, list[float]] = {}
        for row in samples:
            for name, value in row.items():
                if value is None and name in metric_names[row.get("scenario")]:
                    numeric.setdefault(name, [])
                    continue
                if (
                    name in RESERVED
                    or isinstance(value, bool)
                    or not isinstance(value, (int, float))
                ):
                    continue
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError(f"non-finite measurement: {name}")
                numeric.setdefault(name, []).append(value)
        numeric["success"] = [int(row["status"] == "passed") for row in samples]
        for metric, values in sorted(numeric.items()):
            ordered = sorted(values)
            p95 = (
                ordered[(95 * len(ordered) - 1) // 100] if len(ordered) >= 20 else None
            )
            result.append(
                {
                    **descriptor,
                    "metric": metric,
                    "n": len(values),
                    "failures": failures,
                    "attempts": len(samples),
                    "missing": len(samples) - len(values),
                    "min": min(values, default=None),
                    "max": max(values, default=None),
                    "median": median(values) if values else None,
                    "mean": mean(values) if values else None,
                    "p95": p95,
                }
            )
    return result


def _write_csv(path: Path, rows: list[dict]) -> None:
    columns = sorted({key for row in rows for key in row})
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="raise")
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    key: _canonical(value) if isinstance(value, (dict, list)) else value
                    for key, value in row.items()
                }
            )


def write_artifacts(directory: Path, rows: Iterable[dict]) -> list[dict]:
    directory.mkdir(parents=True, exist_ok=True)
    rows = list(rows)
    stats = summarize(rows)
    with (directory / "raw_metrics.jsonl").open(
        "w", encoding="utf-8", newline="\n"
    ) as stream:
        for row in rows:
            stream.write(_canonical(row) + "\n")
    _write_csv(directory / "raw_metrics.csv", rows)
    _write_csv(
        directory / "dht_lookups.csv",
        [row for row in rows if row.get("scenario") in {"FIND_NODE", "FIND_VALUE"}],
    )
    write_summary(directory, stats)
    return stats


def write_summary(directory: Path, stats: list[dict]) -> None:
    (directory / "summary_stats.json").write_text(
        json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_csv(directory / "summary_stats.csv", stats)


def generate_charts(directory: Path, rows: Iterable[dict]) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = list(rows)
    charts = directory / "charts"
    charts.mkdir(parents=True, exist_ok=True)
    paths = []

    def save(
        name: str, values: dict[str, list[float]], title: str, ylabel: str
    ) -> None:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        labels = list(values)
        data = [values[label] for label in labels]
        ax.boxplot(data, tick_labels=labels, showmeans=True)
        ax.set_title(title)
        ax.set_ylabel(ylabel)
        ax.grid(axis="y", alpha=0.25)
        ax.tick_params(axis="x", labelrotation=25)
        fig.tight_layout()
        target = charts / name
        fig.savefig(target, dpi=140)
        plt.close(fig)
        paths.append(target)

    def plot(metric, name, title, unit, select, label):
        values = {}
        for row in rows:
            value = row.get(metric)
            if select(row) and type(value) in (int, float):
                group = (label(row), _group_key(row))
                values.setdefault(group, []).append(float(value))
        if values:
            totals = {}
            for name_label, _ in values:
                totals[name_label] = totals.get(name_label, 0) + 1
            display = {}
            for (name_label, _), measured in sorted(
                values.items(), key=lambda item: str(item[0])
            ):
                suffix = (
                    f" / config {len(display) + 1}" if totals[name_label] > 1 else ""
                )
                display[f"{name_label}{suffix}\nn={len(measured)}"] = measured
            save(name, display, title, unit)

    plot(
        "convergence_s",
        "bootstrap_ready.png",
        "Bootstrap readiness",
        "seconds",
        lambda r: r["scenario"] == "bootstrap",
        lambda r: r["scheme"],
    )
    plot(
        "lookup_ms",
        "find_node_latency.png",
        "Control FIND_NODE latency by bootstrap scheme",
        "ms",
        lambda r: r["series"] == "A"
        and r["scenario"] == "FIND_NODE"
        and r.get("phase") == "control",
        lambda r: r["scheme"],
    )
    for metric, name, unit in (
        ("lookup_ms", "dht_latency.png", "ms"),
        ("rpc_count", "dht_rpc.png", "RPC"),
    ):
        plot(
            metric,
            name,
            "DHT lookups before and after a fault",
            unit,
            lambda r: r["series"] == "B"
            and (
                r["scenario"] == "FIND_VALUE"
                or (
                    r["scenario"] == "FIND_NODE"
                    and r.get("phase") in {"control", "without_seed"}
                )
            ),
            lambda r: f"{r['scenario']} / {r.get('fault', 'none')}",
        )
    sizes = sorted(
        {row["file_size"] for row in rows if row.get("file_size") is not None}
    )
    for size in sizes:
        plot(
            "goodput_bytes_s",
            f"file_goodput_{size}.png",
            f"File goodput, {size} bytes",
            "bytes/s",
            lambda r: r.get("file_size") == size and r["scenario"] == "file",
            lambda r: r["mode"] if r["series"] == "D" else f"ACK {r['fault'].upper()}",
        )
    plot(
        "recovery_ms",
        "tunnel_recovery.png",
        "Relay fault to message ACK",
        "ms",
        lambda r: r["scenario"] == "recovery",
        lambda r: r["fault"],
    )
    return paths


def rebuild(directory: Path, output: Path) -> None:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    rows = validated_rows(directory, manifest)
    output.mkdir(parents=True, exist_ok=True)
    stats = summarize(rows)
    write_summary(output, stats)
    _write_csv(
        output / "dht_lookups.csv",
        [row for row in rows if row.get("scenario") in {"FIND_NODE", "FIND_VALUE"}],
    )
    charts = generate_charts(output, rows)
    if output.resolve() == directory.resolve():
        manifest.update(
            aggregate_count=len(stats),
            charts=[path.relative_to(output).as_posix() for path in charts],
        )
        (directory / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Rebuild I10 tables and charts from a saved experiment"
    )
    parser.add_argument("run", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rebuild(args.run, args.output)


def validate_comparable(rows: Iterable[dict]) -> None:
    """Reject attempts to pool rows whose declared experimental conditions differ."""
    groups: dict[str, set[str]] = {}
    for row in rows:
        groups.setdefault(_group_key(row)[:-1], set()).add(
            _canonical(row.get("config"))
        )
    if any(len(conditions) > 1 for conditions in groups.values()):
        raise ValueError("incomparable experiment conditions in one series")
