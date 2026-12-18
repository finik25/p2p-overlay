"""Cold I07 experiments. Only the controller owns the process and topology maps."""

from datetime import datetime, timezone
import platform
from random import Random
import shutil
import ssl
from time import monotonic, sleep
import tomllib
from uuid import uuid4

from overlay.config import ALPHA, K_BUCKET_SIZE, REPLICATION_FACTOR, load_config
from .runner import (
    ROOT,
    ChildNode,
    RunAuthority,
    close_children,
    _contact_ids,
    _control,
    _control_lookups,
    _node_config,
    _ports_available,
    _snapshot,
    _source_digest,
    _write_json,
)
from .scenarios import candidate_fault, record_fault, transfer_on_path


SCHEMES = ("star", "ring", "tree", "multi-seed")
FAULTS = ("seed", "holder", "candidate", "relay")


class RejectedRun(RuntimeError):
    """A measured acceptance condition requires a fresh run."""


def seeds_for(scheme, index):
    if scheme not in SCHEMES or index < 0:
        raise ValueError("invalid bootstrap scheme or index")
    if index == 0:
        return []
    if scheme == "star":
        return [0]
    if scheme == "tree":
        return [(index - 1) // 2]
    if scheme == "ring":
        return [index - 1]
    return list(range(max(0, index - 3), index))


def probe_plan(n, size, seed):
    pairs = [(s, t) for s in range(n) for t in range(n) if s != t]
    Random(seed).shuffle(pairs)
    if size < 20 or len(pairs) < 2 * size:
        raise ValueError("two distinct rounds of at least 20 probes required")
    return [pairs[:size], pairs[size : 2 * size]]


def round_passed(outcomes):
    return len(outcomes) >= 20 and sum(outcomes) * 100 >= 95 * len(outcomes)


def stable_window(samples, seconds):
    if (
        len(samples) < seconds + 1
        or samples[-1]["elapsed_s"] - samples[0]["elapsed_s"] < seconds
    ):
        return False
    counts = [sample["total"] for sample in samples]
    return (max(counts) - min(counts)) * 10 <= max(1, counts[0])


def readiness(children, ready, plan, options, start, directory):
    deadline = start + options["readiness_deadline_s"]

    def remaining():
        left = deadline - monotonic()
        if left <= 0:
            raise RejectedRun("readiness_deadline")
        return left

    evidence = {"rounds": [], "windows": []}
    try:
        consecutive = 0
        while True:
            pairs = plan[len(evidence["rounds"]) % 2]
            probes = []
            evidence["rounds"].append(probes)
            for source, target in pairs:
                result = _control(
                    children[source],
                    "lookup_node",
                    target_id=ready[target]["node_id"],
                    response_timeout=remaining(),
                )["lookup"]
                probes.append(
                    {
                        "source": source,
                        "target": target,
                        "lookup_id": result["lookup_id"],
                        "found": result["found"],
                        "status": result["status"],
                        "rpc_count": result["rpc_count"],
                    }
                )
            consecutive = (
                consecutive + 1 if round_passed([p["found"] for p in probes]) else 0
            )
            if consecutive < 2:
                continue
            samples = []
            evidence["windows"].append(samples)
            for tick in range(options["readiness_window_s"] + 1):
                if tick:
                    sleep(min(remaining(), max(0, next_tick - monotonic())))  # noqa: F821  (set on the preceding iteration)
                counts = [
                    _control(child, "snapshot", response_timeout=remaining())[
                        "snapshot"
                    ]["contact_count"]
                    for child in children
                ]
                measured = monotonic()
                next_tick = measured + 1  # noqa: F841  (used on the next iteration)
                samples.append(
                    {
                        "elapsed_s": measured - start,
                        "total": sum(counts),
                        "per_node": counts,
                    }
                )
            remaining()
            if stable_window(samples, options["readiness_window_s"]):
                return {
                    "elapsed_s": monotonic() - start,
                    "rounds": len(evidence["rounds"]),
                    "last_successes": [
                        sum(p["found"] for p in r) for r in evidence["rounds"][-2:]
                    ],
                    "window": samples,
                }
            consecutive = 0
    except RuntimeError as exc:
        if monotonic() >= deadline:
            raise RejectedRun("readiness_deadline") from exc
        raise
    finally:
        _write_json(directory / "readiness.json", evidence)


def routing_graph(snapshots, ids):
    members = set(ids)
    if (
        len(members) != len(ids)
        or {s["node_id"] for s in snapshots} != members
        or len(snapshots) != len(ids)
    ):
        raise RejectedRun("incomplete routing snapshots")
    edges = []
    incomplete = 0
    for snap in snapshots:
        source = snap["node_id"]
        contacts = _contact_ids(snap)
        buckets = snap["buckets"]
        if (
            [b["index"] for b in buckets] != list(range(256))
            or any(len(b["contacts"]) > K_BUCKET_SIZE for b in buckets)
            or len(contacts) != sum(len(b["contacts"]) for b in buckets)
            or snap["contact_count"] != len(contacts)
            or source in contacts
            or contacts - members
        ):
            raise RejectedRun("invalid bucket structure")
        for bucket in buckets:
            for c in bucket["contacts"]:
                if (int(source, 16) ^ int(c["node_id"], 16)).bit_length() - 1 != bucket[
                    "index"
                ]:
                    raise RejectedRun("wrong XOR bucket")
                edges.append(
                    {
                        "source": source,
                        "target": c["node_id"],
                        "bucket": bucket["index"],
                    }
                )
        incomplete += len(contacts) < len(ids) - 1
    return {"directed": True, "nodes": ids, "edges": edges}, incomplete


def cold_run(scheme, fault, directory, state, base_port, profile):
    lab, options = profile["lab"], profile["stand"]
    n = lab["N"]
    if (
        scheme not in SCHEMES
        or scheme != lab["scheme"]
        or n != 15
        or fault not in FAULTS
    ):
        raise ValueError("invalid I07 profile")
    if state.is_relative_to(directory) or directory.is_relative_to(state):
        raise ValueError("state and result directories must be separate")
    directory.mkdir(parents=True, exist_ok=False)
    state.mkdir(parents=True, exist_ok=False)
    for name in ("configs", "initiators", "logs", "graphs"):
        (directory / name).mkdir()
    ports = list(range(base_port, base_port + n))
    _ports_available(ports)
    plan = probe_plan(n, options["probes_per_round"], lab["pair_seed"])
    _write_json(directory / "probe-plan.json", plan)
    manifest = {
        "status": "failed",
        "scheme": scheme,
        "fault": fault,
        "N": n,
        "k": K_BUCKET_SIZE,
        "ALPHA": ALPHA,
        "R": REPLICATION_FACTOR,
        "start_order": [],
        "settings": profile,
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "source_sha256": _source_digest(),
        "started_utc": datetime.now(timezone.utc).isoformat(),
    }
    start = monotonic()
    children, ready = [], []
    try:
        authority = RunAuthority()
        for index, port in enumerate(ports):
            parents = [ready[i] for i in seeds_for(scheme, index)]
            label = f"node-{index:02}"
            path = _node_config(
                directory / "configs",
                state / label,
                index,
                port,
                parents,
                security=authority.config,
            )
            child = ChildNode(
                path,
                load_config(path),
                directory / "logs" / f"{label}.stderr.log",
                test_mode="--lab-faults",
            )
            children.append(child)
            peer = child.receive_ready(authority)
            if peer["port"] != port:
                raise RuntimeError("unexpected listener port")
            ready.append(peer)
            manifest["start_order"].append(
                {
                    **peer,
                    "index": index,
                    "elapsed_s": monotonic() - start,
                    "config": path.relative_to(directory).as_posix(),
                    "seeds": [p["node_id"] for p in parents],
                }
            )
            if index < n - 1:
                sleep(lab["start_interval_ms"] / 1000)
        del authority
        ids = [r["node_id"] for r in ready]
        if len(set(ids)) != n or len({r["pid"] for r in ready}) != n:
            raise RuntimeError("non-unique process or identity")
        _write_json(
            directory / "graphs/underlay.json",
            {
                "directed": False,
                "model": "fully reachable loopback",
                "nodes": ids,
                "edges": [
                    {"source": uid, "target": other}
                    for i, uid in enumerate(ids)
                    for other in ids[i + 1 :]
                ],
            },
        )
        _write_json(
            directory / "graphs/bootstrap.json",
            {
                "directed": True,
                "nodes": ids,
                "edges": [
                    {"source": peer["node_id"], "target": seed}
                    for peer in manifest["start_order"]
                    for seed in peer["seeds"]
                ],
            },
        )
        manifest["readiness"] = readiness(
            children, ready, plan, options, start, directory
        )
        snapshots = [_snapshot(c) for c in children]
        _write_json(directory / "routing-ready.json", snapshots)
        graph, incomplete = routing_graph(snapshots, ids)
        _write_json(directory / "graphs/dht-overlay.json", graph)
        manifest["incomplete"] = incomplete
        if incomplete * 100 < 80 * n:
            raise RejectedRun(f"only {incomplete}/{n} incomplete routing tables")
        reserved = frozenset((ids[s], ids[t]) for batch in plan for s, t in batch)
        control = _control_lookups(
            directory,
            children,
            ready,
            options["control_lookups"],
            lab["pair_seed"],
            "control",
            exclude_pairs=reserved,
        )
        manifest["control"] = control
        if control["multihop"] < 30:
            raise RejectedRun(
                f"insufficient unknown targets with confirmed referral: {control}"
            )
        tunnel, failure = transfer_on_path(children, ready, interrupt=fault == "relay")
        _write_json(directory / "graphs/tunnel-route.json", tunnel)
        if fault in ("seed", "holder"):
            failure = record_fault(fault, directory, children, ready)
        elif fault == "candidate":
            failure = candidate_fault(children, ready)
        manifest["injection"] = failure
        _write_json(
            directory / "routing-after-fault.json",
            [_snapshot(c) for c in children if c.process.poll() is None],
        )
    except Exception as exc:
        manifest["reason"] = str(exc)
        raise
    finally:
        errors = []
        try:
            close_children(children)
        except ExceptionGroup as exc:
            errors.extend(str(error) for error in exc.exceptions)
        for child in children:
            try:
                log = child.config.state_dir / "events.jsonl"
                if log.exists():
                    shutil.copyfile(
                        log, directory / "logs" / f"{child.config.state_dir.name}.jsonl"
                    )
            except OSError as exc:
                errors.append(str(exc))
        codes = [c.process.poll() for c in children]
        manifest["exit_codes"] = codes
        try:
            _ports_available([c.config.port for c in children])
        except OSError as exc:
            errors.append(str(exc))
        if "injection" in manifest:
            victim = manifest["injection"]["stop"]["pid"]
            if any(
                code is None or (code != 0) != (child.enrolled_pid == victim)
                for child, code in zip(children, codes, strict=True)
            ):
                errors.append("unexpected process exit status")
        manifest["cleanup_ok"] = not errors and None not in codes
        manifest["cleanup_errors"] = errors
        _write_json(directory / "manifest.json", manifest)
        if not manifest["cleanup_ok"]:
            raise RuntimeError(f"stand cleanup failed: {errors}")
    manifest["status"] = "passed"
    _write_json(directory / "manifest.json", manifest)
    return manifest


def run_series(scheme, fault, results, state, base_port=None):
    schemes = SCHEMES if scheme == "all" else (scheme,)
    jobs = [(s, "seed" if fault == "all" else fault) for s in schemes]
    if fault == "all":
        jobs.extend((schemes[0], f) for f in FAULTS[1:])
    name = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-I07-"
        + uuid4().hex[:8]
    )
    directory, work = (results / name).resolve(), (state / name).resolve()
    if directory.is_relative_to(work) or work.is_relative_to(directory):
        raise ValueError("state and result directories must be separate")
    directory.mkdir(parents=True, exist_ok=False)
    summary = {"status": "failed", "attempts": []}
    try:
        for shape, failure in jobs:
            profile = tomllib.loads(
                (ROOT / "configs" / f"{shape}.toml").read_text(encoding="utf-8")
            )
            for attempt in range(1, profile["stand"]["max_attempts"] + 1):
                label = f"{shape}-{failure}-{attempt}"
                row = {
                    "scheme": shape,
                    "fault": failure,
                    "path": label,
                    "status": "failed",
                }
                summary["attempts"].append(row)
                try:
                    run = cold_run(
                        shape,
                        failure,
                        directory / label,
                        work / label,
                        base_port
                        if base_port is not None
                        else profile["lab"]["base_port"],
                        profile,
                    )
                except RejectedRun as exc:
                    row.update(status="rejected", reason=str(exc))
                    if attempt == profile["stand"]["max_attempts"]:
                        raise
                else:
                    row.update(
                        status="passed",
                        incomplete=run["incomplete"],
                        controls=run["control"]["multihop"],
                        convergence_s=run["readiness"]["elapsed_s"],
                    )
                    break
                finally:
                    _write_json(directory / "summary.json", summary)
        summary["status"] = "passed"
    finally:
        _write_json(directory / "summary.json", summary)
    return directory
