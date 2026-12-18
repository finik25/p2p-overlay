"""Run the I10 matrix. Each attempt keeps its own logs and effective TOML."""

from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import ssl
import tomllib
from uuid import uuid4

from overlay.config import load_profile
from .analytics import (
    generate_charts,
    load_jsonl,
    measurements_digest,
    validated_rows,
    write_artifacts,
)
from .file_scenario import file_run_name, paired_workload, run_files
from .runner import ROOT, _source_digest, _write_json
from .stand import SCHEMES


NETWORK = {"N": 15, "K": 3, "ALPHA": 3, "R": 3}


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def lookup_rows(events, context, controls=(), stopped=None):
    """Join FIND_VALUE's record verdict and FIND_NODE's control trace by operation ID."""
    values = {
        row["lookup_id"]: row for row in events if row["event"] == "record_lookup"
    }
    refresh = {row["target_id"] for row in events if row["event"] == "bucket_refresh"}
    finished_ids = {
        row["lookup_id"] for row in events if row["event"] == "lookup_finished"
    }
    control = {row["lookup_id"]: row for row in controls}
    for event in events:
        finished = event["event"] == "lookup_finished"
        if not finished and (
            event["event"] != "lookup_started" or event["lookup_id"] in finished_ids
        ):
            continue
        lookup_id = event["lookup_id"]
        probe = control.get(lookup_id)
        find_value = event["operation"] == "find_value"
        purpose = event["operation"]
        if purpose == "find_node":
            if event["target_id"] == event["initiator_id"]:
                purpose = "self_lookup"
            elif event["target_id"] in refresh:
                purpose = "bucket_refresh"
        if not finished:
            found = False
        elif find_value:
            found = values.get(lookup_id, {}).get("outcome") == "found"
        elif purpose in {"replicas", "self_lookup", "bucket_refresh"}:
            found = bool(event["closest"]) and event["status"] != "deadline"
        else:
            found = event["found"]
        phase = "control" if probe else "background"
        fault = (
            context.get("fault", "none")
            if stopped and event["time"] >= stopped
            else "none"
        )
        if probe:
            phase = probe["phase"]
        yield {
            **context,
            "fault": fault,
            "phase": phase,
            "purpose": purpose,
            "scenario": "FIND_VALUE" if find_value else "FIND_NODE",
            "source_id": event["initiator_id"],
            "node_id": event["initiator_id"],
            "target_id": event["target_id"],
            "operation_id": lookup_id,
            "status": "passed" if found else "failed",
            "lookup_ms": event.get("elapsed_ms"),
            "reason": None if finished else "missing_lookup_finished",
            "rpc_count": event.get("rpc_count"),
            "iterations": event.get("iteration_count"),
            "multihop": int(probe["confirmed_multihop"])
            if probe and "confirmed_multihop" in probe
            else None,
            "route": [
                probe["initiator_id"],
                probe["intermediate_id"],
                probe["target_id"],
            ]
            if probe and probe.get("confirmed_multihop")
            else None,
        }


def _collect(directory, context, rows):
    manifest = _read(directory / "manifest.json")
    controls_path = directory / "lookups.jsonl"
    controls = load_jsonl(controls_path) if controls_path.exists() else []
    readiness_path = directory / "readiness.json"
    if readiness_path.exists():
        controls.extend(
            {"lookup_id": p["lookup_id"], "phase": "readiness"}
            for batch in _read(readiness_path)["rounds"]
            for p in batch
        )
    failure = manifest.get("injection") or {}
    stopped = failure.get("stop", {}).get("utc")
    for log in sorted((directory / "logs").glob("*.jsonl")):
        events = load_jsonl(log)
        rows.extend(lookup_rows(events, context, controls, stopped))
        routes = {
            e["tunnel_id"]: e["route"]
            for e in events
            if e["event"] == "tunnel_state" and e["state"] == "ACTIVE"
        }
        for event in events:
            if event["event"] == "session_sample":
                rows.append(
                    {
                        **context,
                        "scenario": "text_session",
                        "fault": "none",
                        "node_id": routes[event["tunnel_id"]][0],
                        "operation_id": event["message_id"],
                        "route": routes[event["tunnel_id"]],
                        **{
                            k: event[k]
                            for k in (
                                "phase",
                                "session_id",
                                "status",
                                "elapsed_ms",
                                "build_ms",
                                "first_ack_ms",
                            )
                            if k in event
                        },
                    }
                )
    return manifest


def reanalyze(directory: Path, output: Path) -> None:
    """Reconstruct lookup semantics from original event logs without rewriting the experiment."""
    directory, output = directory.resolve(), output.resolve()
    if output.is_relative_to(directory) or directory.is_relative_to(output):
        raise ValueError("use a separate directory for reanalysis")
    manifest = _read(directory / "manifest.json")
    saved = validated_rows(directory, manifest)
    rows = []
    sources = {}
    for job in manifest["jobs"]:
        trial = job["trial_id"]
        folder = directory / trial
        context = {
            k: job[k]
            for k in (
                "run_id",
                "trial_id",
                "seed",
                "series",
                "mode",
                "scheme",
                "config",
            )
        }
        trial_manifest = (
            _read(folder / "manifest.json")
            if (folder / "manifest.json").exists()
            else {}
        )
        sources[trial] = trial_manifest.get("source_sha256", job.get("source_sha256"))
        context.update(source_sha256=sources[trial], fault=job.get("fault", "none"))
        if trial_manifest:
            _collect(folder, context, rows)
        rows.append(
            {
                **context,
                "scenario": "stand_attempt",
                "status": job["status"],
                "reason": job.get("reason"),
            }
        )
    for row in saved:
        if row["scenario"] not in {
            "FIND_NODE",
            "FIND_VALUE",
            "text_session",
            "stand_attempt",
        }:
            rows.append({**row, "source_sha256": sources[row["trial_id"]]})

    def operation_ids(samples):
        return {
            (r["trial_id"], r["operation_id"])
            for r in samples
            if r["scenario"] in {"FIND_NODE", "FIND_VALUE", "text_session"}
        }

    if not operation_ids(saved) <= operation_ids(rows):
        raise ValueError("trial logs are missing previously measured operations")
    output.mkdir(parents=True, exist_ok=True)
    stats = write_artifacts(output, rows)
    charts = generate_charts(output, rows)
    _write_json(
        output / "manifest.json",
        {
            "run_id": manifest["run_id"],
            "row_count": len(rows),
            "aggregate_count": len(stats),
            "raw_sha256": measurements_digest(output),
            "original_raw_sha256": measurements_digest(directory),
            "jobs": len(manifest["jobs"]),
            "charts": [path.relative_to(output).as_posix() for path in charts],
        },
    )


def validate_matrix(rows, repetitions):
    """Require a complete set of attempted samples in each comparable cell."""
    for scheme in SCHEMES:
        boots = [
            row
            for row in rows
            if row["scenario"] == "bootstrap"
            and row["scheme"] == scheme
            and row["status"] == "passed"
        ]
        if len({row["seed"] for row in boots}) < 5:
            raise ValueError(f"{scheme}: fewer than five cold starts")
        controls = {
            r["operation_id"]
            for r in rows
            if r["series"] == "A"
            and r["scheme"] == scheme
            and r["scenario"] == "FIND_NODE"
            and r["phase"] == "control"
            and r["multihop"]
        }
        if len(controls) < 30:
            raise ValueError(f"{scheme}: insufficient multihop controls")
    for series, scenario, fault in (
        ("B", "FIND_VALUE", "holder"),
        ("C", "recovery", "relay"),
    ):
        seeds = {
            r["seed"]
            for r in rows
            if r["series"] == series
            and r["scenario"] == scenario
            and r.get("fault") == fault
            and r["status"] == "passed"
        }
        if len(seeds) < 5:
            raise ValueError(f"insufficient independent {fault} recoveries")
    sessions = {}
    for row in rows:
        if (
            row["scenario"] == "text_session"
            and row["phase"] == "established"
            and row["status"] == "passed"
        ):
            sessions.setdefault((row["trial_id"], row["session_id"]), set()).add(
                row["operation_id"]
            )
    if not any(len(ids) >= 30 for ids in sessions.values()):
        raise ValueError("insufficient messages on an established session")
    for series, mode, workload in [
        ("C", "baseline", paired_workload(0)),
        *[
            (
                "D",
                mode,
                [
                    (size, fault)
                    for size, fault in paired_workload(0)
                    if fault == "none"
                ],
            )
            for mode in ("baseline", "delay_only", "loss_only")
        ],
    ]:
        for size, fault in workload:
            matches = [
                row
                for row in rows
                if row["series"] == series
                and row["mode"] == mode
                and row.get("file_size") == size
                and row.get("fault") == fault
            ]
            accepted = [r for r in matches if r["status"] == "passed"]
            if len({r["operation_id"] for r in accepted}) < repetitions or (
                series == "C" and len({r["seed"] for r in accepted}) < repetitions
            ):
                raise ValueError(
                    f"{series} {mode} {size} {fault}: incomplete sample count"
                )
    if any(any(row["config"].get(k) != v for k, v in NETWORK.items()) for row in rows):
        raise ValueError("unexpected network parameters in measurements")


def completed_file_trial(jobs, rows, seed, series, mode):
    for job in jobs:
        if (
            job["status"] != "passed"
            or job.get("fault") is not None
            or (job["seed"], job["series"], job["mode"]) != (seed, series, mode)
        ):
            continue
        samples = [r for r in rows if r.get("trial_id") == job["trial_id"]]
        if any(r["scenario"] == "file" for r in samples) and (
            series != "C" or any(r["scenario"] == "text_session" for r in samples)
        ):
            return True
    return False


def run_experiments(
    results: Path,
    state: Path,
    base_port: int = 19701,
    *,
    file_repetitions: int = 5,
    resume: Path | None = None,
) -> Path:
    if type(file_repetitions) is not int or file_repetitions < 5:
        raise ValueError("I10 requires at least five file repetitions")
    if not 1 <= base_port <= 65536 - 15:
        raise ValueError("invalid listener range")
    started = datetime.now(timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-I10-" + uuid4().hex[:8]
    directory = (
        resume.resolve() if resume else (results / "experiments" / run_id).resolve()
    )
    if resume:
        manifest = _read(directory / "manifest.json")
        run_id = manifest["run_id"]
        if manifest["file_repetitions"] != file_repetitions:
            raise ValueError("resume requires the original file repetition count")
    work = (state / run_id).resolve()
    if work.is_relative_to(directory) or directory.is_relative_to(work):
        raise ValueError("state and result directories must be separate")
    if resume:
        rows = validated_rows(directory, manifest)
        versions = {}
        for job in manifest["jobs"]:
            folder_manifest = directory / job["trial_id"] / "manifest.json"
            if folder_manifest.exists():
                versions[job["trial_id"]] = _read(folder_manifest).get("source_sha256")
        for row in rows:
            row.setdefault("source_sha256", versions.get(row["trial_id"]))
        manifest.setdefault("resumes", []).append(
            {"utc": started.isoformat(), "source_sha256": _source_digest()}
        )
    else:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "raw").mkdir()
        (directory / "capture").mkdir()
        rows = []
        manifest = {
            "run_id": run_id,
            "status": "failed",
            "source_sha256": _source_digest(),
            "file_repetitions": file_repetitions,
            "started_utc": started.isoformat(),
            "python": platform.python_version(),
            "openssl": ssl.OPENSSL_VERSION,
            "jobs": [],
        }

    def context(folder, seed, series, scheme, mode, settings):
        return {
            "run_id": run_id,
            "trial_id": folder.relative_to(directory).as_posix(),
            "seed": seed,
            "series": series,
            "scheme": scheme,
            "mode": mode,
            "config": {**NETWORK, **settings},
            "source_sha256": source_digest,
        }

    source_digest = _source_digest()
    manifest["status"] = "failed"

    def collect_stand(scheme, fault, seed, series):
        from .stand import cold_run

        matching = [
            job
            for job in manifest["jobs"]
            if (job["series"], job["scheme"], job.get("fault"), job["seed"])
            == (series, scheme, fault, seed)
        ]
        if any(job["status"] == "passed" for job in matching):
            return True
        profile = tomllib.loads(
            (ROOT / "configs" / f"{scheme}.toml").read_text(encoding="utf-8")
        )
        profile["lab"]["pair_seed"] = seed
        settings = {
            "readiness": {key: value for key, value in profile["stand"].items()}
        }
        first = len(matching) + 1
        for attempt in range(first, first + profile["stand"]["max_attempts"]):
            label = f"{series}-{scheme}-{fault}-{seed}-{attempt}"
            folder = directory / "raw" / label
            info = context(folder, seed, series, scheme, "baseline", settings)
            job = {**info, "fault": fault, "status": "failed"}
            manifest["jobs"].append(job)
            try:
                cold_run(scheme, fault, folder, work / label, base_port, profile)
            except (RuntimeError, OSError) as exc:
                job["reason"] = str(exc)
            except BaseException as exc:
                job["reason"] = type(exc).__name__
                raise
            else:
                job["status"] = "passed"
            finally:
                rows.append(
                    {
                        **info,
                        "scenario": "stand_attempt",
                        "fault": fault,
                        "status": job["status"],
                        "reason": job.get("reason"),
                    }
                )
                result = {}
                if (folder / "manifest.json").exists():
                    result = _collect(folder, {**info, "fault": fault}, rows)
                    if series == "A":
                        snapshot = folder / "routing-ready.json"
                        if snapshot.exists():
                            for node in _read(snapshot):
                                rows.append(
                                    {
                                        **info,
                                        "scenario": "routing",
                                        "status": job["status"],
                                        "node_id": node["node_id"],
                                        "contacts": node["contact_count"],
                                    }
                                )
                    injection = result.get("injection") or {}
                    if series == "B" and injection.get("publication"):
                        rows.append(
                            {
                                **info,
                                "scenario": "STORE",
                                "fault": "none",
                                "status": "passed",
                                "replica_acks": len(
                                    injection["publication"]["replication"][
                                        "acknowledgements"
                                    ]
                                ),
                                "target_id": injection["publication"]["key"],
                            }
                        )
                    if series == "C" and injection.get("replacement"):
                        rows.append(
                            {
                                **info,
                                "scenario": "recovery",
                                "fault": "relay",
                                "status": job["status"],
                                "node_id": injection["replacement"]["route"][0],
                                "route": injection["replacement"]["route"],
                                "recovery_ms": injection["recovery_ms"],
                                "observed_detection_ms": injection.get(
                                    "observed_detection_ms"
                                ),
                            }
                        )
                if series == "A":
                    ready = result.get("readiness", {})
                    rows.append(
                        {
                            **info,
                            "scenario": "bootstrap",
                            "status": "passed" if ready else "failed",
                            "convergence_s": ready.get("elapsed_s"),
                            "incomplete": result.get("incomplete"),
                        }
                    )
                _write_json(directory / "manifest.json", manifest)
            if job["status"] == "passed":
                return True
        return False

    def files(seed, series, mode, model, cases):
        if completed_file_trial(manifest["jobs"], rows, seed, series, mode):
            return True
        name = file_run_name(mode)
        folder = directory / "raw" / name
        info = context(
            folder,
            seed,
            series,
            "star",
            mode,
            {"files_enabled": True, "impairment": model},
        )
        job = {**info, "status": "failed"}
        manifest["jobs"].append(job)
        try:
            run_files(
                directory / "raw",
                work,
                base_port,
                enabled=True,
                impairment=model,
                mode=mode,
                node_count=15,
                workload=cases,
                seed=seed,
                session_samples=31 if series == "C" else 0,
                run_name=name,
            )
        except BaseException as exc:
            job["reason"] = type(exc).__name__
            raise
        finally:
            if (folder / "manifest.json").exists():
                result = _collect(folder, info, rows)
                job.update(
                    status="failed" if job.get("reason") else result["status"],
                    reason=job.get("reason") or result.get("reason"),
                )
                _file_rows(info, result, rows)
            rows.append(
                {
                    **info,
                    "scenario": "stand_attempt",
                    "status": job["status"],
                    "reason": job.get("reason"),
                }
            )
            _write_json(directory / "manifest.json", manifest)
        return job["status"] == "passed"

    def _file_rows(info, result, rows):
        if "text" in result:
            delivery = result["text"]
            rows.append(
                {
                    **info,
                    "scenario": "text",
                    "fault": "none",
                    "status": "passed",
                    "node_id": result["nodes"][0]["node_id"],
                    "operation_id": delivery["message_id"],
                    "attempt": delivery["attempt"],
                }
            )
        for sample in result["samples"]:
            rows.append(
                {
                    **info,
                    "scenario": "file",
                    "fault": sample["drop"],
                    "file_size": sample["size"],
                    "status": sample["status"],
                    "operation_id": sample.get("file_id"),
                    "node_id": result["nodes"][0]["node_id"],
                    "route": sample.get("route"),
                    "routes": sample.get("routes"),
                    "goodput_bytes_s": sample.get("goodput_bytes_s"),
                    "elapsed_s": sample.get("elapsed_s"),
                    "sha256": sample.get("sha256"),
                    "retries": sum(sample["retries"].values())
                    if "retries" in sample
                    else None,
                }
            )
        if "impairment" in result:
            measured = result["impairment"]
            rows.append(
                {
                    **info,
                    "scenario": "transport",
                    "status": result["status"],
                    **{
                        key: measured[key]
                        for key in ("attempt_count", "drop_count", "delay_event_count")
                    },
                }
            )

    try:
        completed = []
        for repetition in range(5):
            seed = 52202 + repetition
            for scheme in SCHEMES:
                completed.append(collect_stand(scheme, "seed", seed, "A"))
            for fault, series in (("seed", "B"), ("holder", "B"), ("relay", "C")):
                completed.append(collect_stand("star", fault, seed, series))
        for repetition in range(file_repetitions):
            completed.append(
                files(
                    52202 + repetition,
                    "C",
                    "baseline",
                    None,
                    paired_workload(repetition),
                )
            )
        configured = load_profile(ROOT / "configs" / "impairment.toml")["transport"][
            "impairment"
        ]
        for mode, model in (
            ("baseline", None),
            ("delay_only", configured | {"drop_rate": 0.0}),
            ("loss_only", configured | {"delay_ms": 0, "jitter_ms": 0}),
        ):
            cases = [
                (size, "none") for size, fault in paired_workload(0) if fault == "none"
            ] * file_repetitions
            completed.append(files(52202, "D", mode, model, cases))
        if all(completed):
            validate_matrix(rows, file_repetitions)
            manifest["status"] = "passed"
    finally:
        stats = write_artifacts(directory, rows)
        charts = generate_charts(directory, rows)
        manifest.update(
            row_count=len(rows),
            aggregate_count=len(stats),
            raw_sha256=measurements_digest(directory),
            charts=[path.relative_to(directory).as_posix() for path in charts],
        )
        _write_json(directory / "manifest.json", manifest)
    if manifest["status"] != "passed":
        raise RuntimeError(f"experiment matrix incomplete: {directory}")
    return directory


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--base-port", type=int, default=19701)
    parser.add_argument("--file-repetitions", type=int, default=5)
    parser.add_argument("--resume", type=Path)
    parser.add_argument(
        "--reanalyze", nargs=2, type=Path, metavar=("ARCHIVE", "OUTPUT")
    )
    args = parser.parse_args()
    if args.reanalyze:
        reanalyze(*args.reanalyze)
        return
    print(
        run_experiments(
            args.results,
            args.state,
            args.base_port,
            file_repetitions=args.file_repetitions,
            resume=args.resume,
        )
    )


if __name__ == "__main__":
    main()
