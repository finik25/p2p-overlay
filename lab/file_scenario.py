"""Compare I08 file delivery with the extension off and on."""

import argparse
from datetime import datetime, timezone
from hashlib import file_digest, shake_256
from itertools import product
from pathlib import Path
import shutil
import tomllib
from time import monotonic
from uuid import uuid4

from overlay.config import load_config
from overlay.protocol.frame import FILE_CHUNK_BYTES
from .runner import (
    ROOT,
    ChildNode,
    RunAuthority,
    close_children,
    _control,
    _node_config,
    _ports_available,
    _settle,
    _source_digest,
    _write_json,
)
from .scenarios import _events


def file_run_name(mode):
    iteration = "I09" if mode in {"baseline", "delay_only", "loss_only"} else "I08"
    return (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + f"-{iteration}-"
        + uuid4().hex[:8]
    )


def run_files(
    results: Path,
    state: Path,
    base_port: int,
    *,
    enabled: bool,
    impairment: dict | None = None,
    mode: str = "custom",
    node_count: int = 7,
    workload=None,
    seed: int | None = None,
    session_samples: int = 0,
    run_name: str | None = None,
) -> Path:
    if type(node_count) is not int or not 2 <= node_count <= 15:
        raise ValueError("invalid process count")
    iteration = "I09" if mode in {"baseline", "delay_only", "loss_only"} else "I08"
    name = file_run_name(mode) if run_name is None else run_name
    if not name or Path(name).name != name or name in {".", ".."}:
        raise ValueError("invalid trial directory name")
    directory, work = (results / name).resolve(), (state / name).resolve()
    if directory.is_relative_to(work) or work.is_relative_to(directory):
        raise ValueError("state and result directories must be separate")
    for subdir in ("configs", "logs"):
        (directory / subdir).mkdir(parents=True)
    samples = work / "samples"
    samples.mkdir(parents=True)
    app = tomllib.loads((ROOT / "configs/baseline.toml").read_text(encoding="utf-8"))[
        "app"
    ]
    app["files_enabled"] = enabled
    authority = RunAuthority()
    children, ready = [], []
    manifest = {
        "status": "failed",
        "scenario": iteration,
        "mode": mode,
        "files_enabled": enabled,
        "samples": [],
        "source_sha256": _source_digest(),
        "seed": seed,
        "N": node_count,
        "nodes": ready,
    }
    started = monotonic()
    try:
        for index in range(node_count):
            label = f"node-{index}"
            path = _node_config(
                directory / "configs",
                work / label,
                index,
                base_port + index,
                ready[0] if ready else None,
                security=authority.config,
                app=app,
                transport_impairment=impairment,
            )
            child = ChildNode(
                path,
                load_config(path),
                directory / "logs" / f"{label}.stderr.log",
                test_mode="--lab-faults",
            )
            children.append(child)
            ready.append(child.receive_ready(authority))
        del authority
        manifest["nodes"] = ready
        manifest["N"] = node_count
        if seed is None:
            _settle(children)
        else:
            from .stand import probe_plan, readiness

            options = {"readiness_window_s": 10, "readiness_deadline_s": 120}
            manifest["readiness"] = readiness(
                children,
                ready,
                probe_plan(node_count, 20, seed),
                options,
                started,
                directory,
            )
        sender, receiver = children[0], children[-1]
        source_id, destination = ready[0]["node_id"], ready[-1]["node_id"]
        source_snapshot = _control(sender, "snapshot")["snapshot"]
        source_contacts = {
            contact["node_id"]
            for bucket in source_snapshot["buckets"]
            for contact in bucket["contacts"]
        }
        unknown = next(
            (
                peer["node_id"]
                for peer in ready[1:]
                if peer["node_id"] not in source_contacts
            ),
            None,
        )
        lookup_target = unknown or "ff" * 32
        lookup_started = monotonic()
        lookup = _control(sender, "lookup_node", target_id=lookup_target)["lookup"]
        lookup_elapsed_ms = (monotonic() - lookup_started) * 1000
        if not lookup["rpc_count"]:
            raise RuntimeError("impaired FIND_NODE lookup did not issue an RPC")
        record_started = monotonic()
        published = _control(sender, "publish_record")
        fetched = _control(receiver, "get_record", key=published["key"])["record"]
        find_value_elapsed_ms = (monotonic() - record_started) * 1000
        if fetched is None or fetched != published["record"]:
            raise RuntimeError(
                "impaired FIND_VALUE did not return the published record"
            )
        manifest["dht"] = {
            "lookup": {
                "target_id": lookup_target,
                "target_absent_before": True,
                "rpc_count": lookup["rpc_count"],
                "found": lookup["found"],
                "elapsed_ms": lookup_elapsed_ms,
            },
            "find_value": {
                "key": published["key"],
                "matched": fetched == published["record"],
                "elapsed_ms": find_value_elapsed_ms,
                "replica_acks": published["replication"]["acknowledgements"],
            },
        }
        manifest["text"] = _control(
            sender, "send_text", destination=destination, text="I08 baseline"
        )["delivery"]
        if manifest["text"]["status"] != "delivered":
            raise RuntimeError("text regression")
        if session_samples:
            manifest["session_samples"] = _control(
                sender,
                "measure_text_session",
                destination=destination,
                count=session_samples,
                text="I10 session",
                response_timeout=65,
            )["samples"]
        cases = (
            workload
            if workload is not None
            else (
                (0, "begin"),
                (FILE_CHUNK_BYTES, "block"),
                (FILE_CHUNK_BYTES + 17, "end"),
            )
        )
        for size, drop in cases:
            path = samples / f"sample-{size}.bin"
            path.write_bytes(shake_256(path.name.encode()).digest(size))
            sample = {"size": size, "drop": drop, "status": "failed"}
            manifest["samples"].append(sample)
            if enabled and drop != "none":
                _control(receiver, "drop_next_file_ack", phase=drop)
            request_id = uuid4().hex
            sender.send(
                id=request_id,
                command="send_file",
                destination=destination,
                path=str(path),
            )
            reply = sender.receive(45 if workload is not None else 20)
            if reply.get("id") != request_id:
                raise RuntimeError("unexpected file command response")
            if not enabled:
                if reply.get("status") != "error" or reply.get("code") != "BAD_SCHEMA":
                    raise RuntimeError("disabled file service accepted a send")
                sample.update(result="disabled", status="passed")
                continue
            if reply.get("status") != "ok":
                raise RuntimeError(f"file transfer failed at phase {drop}: {reply}")
            result = reply["transfer"]
            final = (
                receiver.config.state_dir / "inbox" / f"{source_id}-{result['file_id']}"
            )
            with final.open("rb") as received, path.open("rb") as original:
                digest_ok = (
                    file_digest(received, "sha256").hexdigest()
                    == file_digest(original, "sha256").hexdigest()
                    == result["sha256"]
                )
            rows = [
                e for e in _events(receiver) if e.get("file_id") == result["file_id"]
            ]
            accepted = [e for e in rows if e["event"] == "file_accepted"]
            blocks = [
                e["index"]
                for e in accepted
                if e["phase"] == "block" and e["status"] == "ok"
            ]
            active = [
                e
                for e in _events(sender)
                if e["event"] == "tunnel_state" and e["state"] == "ACTIVE"
            ]
            (final_route,) = [
                e["route"] for e in active if e["tunnel_id"] == result["tunnel_id"]
            ]
            ack_retry_ok = drop == "none" or (
                result["retries"][drop] >= 1
                and any(
                    e["phase"] == drop and e["status"] == "duplicate" for e in accepted
                )
                and (
                    workload is not None
                    or impairment is not None
                    or result["retries"][drop] == 1
                )
            )
            if (
                not digest_ok
                or not ack_retry_ok
                or len(blocks) != result["unique_blocks"]
                or len(set(blocks)) != len(blocks)
                or len(final_route) < 5
                or len(set(final_route)) != len(final_route)
            ):
                raise RuntimeError(
                    f"file delivery evidence incomplete for phase {drop}"
                )
            sample.update(
                result,
                digest_matches=digest_ok,
                stored_blocks=len(blocks),
                status="passed",
                route=final_route,
            )
        if enabled and len(
            list((receiver.config.state_dir / "inbox").iterdir())
        ) != len(manifest["samples"]):
            raise RuntimeError("duplicate or missing final file")
        event_logs = [_events(child) for child in children]
        attempts = [
            row
            for log in event_logs
            for row in log
            if row["event"] in ("impairment_drop", "impairment_delivery")
        ]
        drops = [row for row in attempts if row["event"] == "impairment_drop"]
        deliveries = [row for row in attempts if row["event"] == "impairment_delivery"]
        delays = [
            row["delay_ms"]
            for log in event_logs
            for row in log
            if row["event"] == "impairment_delay"
        ]
        manifest["impairment"] = {
            "parameters": impairment
            or {
                "enabled": False,
                "delay_ms": 0,
                "jitter_ms": 0,
                "drop_rate": 0.0,
                "virtual_segment_bytes": 1200,
                "retry_delay_ms": 100,
                "max_attempts": 5,
                "seed": 0,
            },
            "attempt_count": len(attempts),
            "drop_count": len(drops),
            "delivery_count": len(deliveries),
            "delay_event_count": len(delays),
            "sampled_delay_ms": delays,
            "application_retries": sum(
                sum(sample.get("retries", {}).values())
                for sample in manifest["samples"]
            ),
        }
        manifest["status"] = "passed"
    except Exception as exc:
        manifest["reason"] = str(exc)
        if workload is None:
            raise
    finally:
        try:
            close_children(children)
            _ports_available(peer["port"] for peer in ready)
        except BaseException:
            manifest.update(cleanup_ok=False, status="failed")
            raise
        else:
            manifest["cleanup_ok"] = True
        finally:
            manifest["exit_codes"] = [c.process.poll() for c in children]
            _write_json(directory / "manifest.json", manifest)
        for child in children:
            log = child.config.state_dir / "events.jsonl"
            if log.exists():
                shutil.copyfile(
                    log, directory / "logs" / f"{child.config.state_dir.name}.jsonl"
                )
    return directory


def paired_workload(repetition: int) -> list[tuple[int, str]]:
    phases = ("none", "begin", "block", "end")
    offset = repetition % len(phases)
    return list(
        product(
            (1024, FILE_CHUNK_BYTES, FILE_CHUNK_BYTES + 17),
            phases[offset:] + phases[:offset],
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--base-port", type=int, default=19501)
    parser.add_argument("--mode", choices=("both", "off", "on"), default="both")
    args = parser.parse_args()
    for enabled in {"both": (False, True), "off": (False,), "on": (True,)}[args.mode]:
        directory = run_files(args.results, args.state, args.base_port, enabled=enabled)
        print(f"I08 files_enabled={enabled}: {directory}")


if __name__ == "__main__":
    main()
