"""Run the transport demonstration or the multi-process DHT pilot."""

import argparse
import asyncio
from contextlib import suppress
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
from queue import Empty, Queue
import platform
from random import Random
from secrets import token_bytes
import shutil
import socket
import ssl
import subprocess
import sys
from threading import Thread
from time import monotonic, sleep
import tomllib
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from overlay.config import ALPHA, K_BUCKET_SIZE, NodeConfig, SecurityConfig, load_config
from overlay.security.certificates import issue_admission


ROOT = Path(__file__).resolve().parents[1]
COMMAND_TIMEOUT = 20


class RunAuthority:
    """Offline issuer. Only its public configuration leaves the controller."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self._run_id = token_bytes(16)
        self.config = SecurityConfig(
            self._run_id.hex(),
            self._key.public_key().public_bytes_raw().hex(),
        )

    def ticket(self, certificate: bytes, node_id: bytes) -> bytes:
        return issue_admission(
            self._key, self._run_id, certificate, expected_peer=node_id
        ).ticket


class ChildNode:
    def __init__(
        self,
        path: Path,
        config: NodeConfig,
        stderr: Path,
        *,
        test_mode: str | tuple[str, ...] | None = None,
    ) -> None:
        self.config = config
        self.enrolled_pid = None
        self.responses = Queue()
        flags = (
            []
            if test_mode is None
            else [test_mode]
            if isinstance(test_mode, str)
            else list(test_mode)
        )
        executable = sys.executable
        environment = None
        if os.name == "nt" and sys.prefix != sys.base_prefix:
            # Use the same venv as the Windows launcher, but own the interpreter
            # process directly, including before its first enrollment response.
            executable = sys._base_executable
            environment = dict(os.environ, __PYVENV_LAUNCHER__=sys.executable)
        with stderr.open("w", encoding="utf-8") as diagnostic:
            self.process = subprocess.Popen(
                [
                    executable,
                    str(ROOT / "main.py"),
                    "--config",
                    str(path),
                    "--state-dir",
                    str(config.state_dir),
                    "--port",
                    str(config.port),
                    "--enroll",
                    *flags,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=diagnostic,
                encoding="utf-8",
                cwd=ROOT,
                env=environment,
            )
        self.reader = Thread(target=self._read, daemon=True)
        try:
            self.reader.start()
        except BaseException:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process.stdout.close()
            raise

    def _read(self) -> None:
        try:
            for line in self.process.stdout:
                self.responses.put(line)
        finally:
            self.responses.put(None)

    def send(self, **command) -> None:
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()

    def receive(self, timeout: float = COMMAND_TIMEOUT) -> dict:
        try:
            line = self.responses.get(timeout=timeout)
        except Empty as exc:
            raise RuntimeError("node control timed out") from exc
        if line is None:
            raise RuntimeError("node exited, see stderr log")
        return json.loads(line)

    def receive_ready(self, authority: RunAuthority) -> dict:
        enrollment = self.receive()
        if (
            enrollment.get("event") != "enrollment"
            or self.config.security != authority.config
        ):
            raise RuntimeError("expected an enrollment request for this run")
        node_id = enrollment["node_id"]
        if enrollment["pid"] != self.process.pid:
            raise RuntimeError("enrollment PID differs from owned process")
        self.enrolled_pid = self.process.pid
        ticket = authority.ticket(
            bytes.fromhex(enrollment["cert_der"]), bytes.fromhex(node_id)
        )
        self.send(command="admit", ticket=ticket.hex())
        ready = self.receive()
        if (
            ready.get("event") != "ready"
            or ready.get("node_id") != node_id
            or ready.get("pid") != enrollment.get("pid")
        ):
            raise RuntimeError("node ready identity does not match enrolled identity")
        return ready

    def terminate_enrolled(self) -> None:
        if self.enrolled_pid is None or self.process.poll() is not None:
            raise RuntimeError("no running enrolled node to stop")
        self.process.kill()
        self.process.wait(timeout=5)

    def close(self) -> None:
        try:
            if self.process.poll() is None and not self.process.stdin.closed:
                self.send(id="stop", command="stop")
                self.process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=5)
            self.reader.join(timeout=5)
            with suppress(OSError):
                self.process.stdin.close()
            self.process.stdout.close()


def close_children(children):
    errors = []
    for child in children:
        try:
            child.close()
        except BaseException as exc:
            errors.append(exc)
    if errors:
        raise BaseExceptionGroup("node shutdown failed", errors)


def _ports_available(ports):
    for port in ports:
        with socket.socket() as sock:
            if os.name == "posix":
                # Match asyncio.start_server so TIME_WAIT does not block a restart.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))


async def _expect_disconnect(port: int, data: bytes, *, eof: bool) -> None:
    async with asyncio.timeout(5):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(data)
            await writer.drain()
            if eof:
                writer.write_eof()
            if await reader.read(1):
                raise RuntimeError(
                    "malformed or incomplete probe received unexpected data"
                )
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()


def _verify(events: list[list[dict]]) -> dict:
    sent = [row for log in events for row in log if row["event"] == "frame_sent"]
    received = [
        row for log in events for row in log if row["event"] == "frame_received"
    ]

    def signature(row: dict) -> tuple:
        return row["type"], row["request_id"], row["size"]

    if len(sent) != 200 or sorted(map(signature, sent)) != sorted(
        map(signature, received)
    ):
        raise RuntimeError("incomplete or uncorrelated exchange")
    for log in events:
        reasons = {e["reason"] for e in log if e["event"] == "connection_closed"}
        if (
            not {"handshake_timeout", "truncated_admission", "local_close", "peer_eof"}
            <= reasons
        ):
            raise RuntimeError(
                "missing admission timeout, truncated admission or clean close"
            )
        _verify_tls(log)
        if len({e["size"] for e in log if e["event"] == "frame_received"}) < 2:
            raise RuntimeError("expected frames of different lengths")
    return {
        "rpc_exchanges": 100,
        "frames": len(sent),
        "tls_version": "TLSv1.3",
        "distinct_payload_sizes": sorted({e["size"] for e in sent}),
    }


def _verify_tls(events: list[dict]) -> None:
    authenticated = set()
    for event in events:
        if event["event"] == "tls_handshake":
            if event["tls_version"] != "TLSv1.3":
                raise RuntimeError("unexpected negotiated TLS version")
            authenticated.add(event["connection_id"])
        if (
            event["event"] in ("frame_sent", "frame_received")
            and event["connection_id"] not in authenticated
        ):
            raise RuntimeError("RPC was logged before authentication")


def _source_digest() -> str:
    digest = sha256()
    files = [
        ROOT / "main.py",
        *sorted((ROOT / "lab").glob("*.py")),
        *sorted((ROOT / "src").rglob("*.py")),
    ]
    for path in files:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def run_demo(
    results_root: Path,
    state_root: Path,
    ports: tuple[int, int] | None = None,
) -> tuple[Path, dict]:
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    )
    directory = (results_root / run_id).resolve()
    state = (state_root / run_id).resolve()
    if state.is_relative_to(directory) or directory.is_relative_to(state):
        raise ValueError("state and result directories must be separate")
    (directory / "configs").mkdir(parents=True)
    authority = RunAuthority()
    paths = []
    for index, label in enumerate("ab"):
        template = ROOT / "configs" / f"node-{label}.toml"
        path = directory / "configs" / template.name
        values = tomllib.loads(template.read_text(encoding="utf-8"))
        values["node"]["NODE_STATE_DIR"] = str(state / path.stem)
        if ports is not None:
            values["node"]["LISTEN_PORT"] = ports[index]
        _write_node_config(path, values, authority.config)
        paths.append(path)
    configs = [load_config(path) for path in paths]
    if (
        configs[0].port == configs[1].port
        or configs[0].state_dir == configs[1].state_dir
    ):
        raise ValueError("the nodes require distinct ports and state directories")
    manifest = {
        "run_id": run_id,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "time_base": "UTC",
        "N": 2,
        "scenario": "I04 authenticated transport baseline",
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "package_version": version("p2p-overlay"),
        "source_sha256": _source_digest(),
        "nodes": [asdict(config) for config in configs],
        "status": "failed",
    }
    children = []
    try:
        for path, config in zip(paths, configs, strict=True):
            children.append(
                ChildNode(path, config, directory / f"{path.stem}.stderr.log")
            )
        ready = [child.receive_ready(authority) for child in children]
        del authority
        if len({row.get("pid") for row in ready}) != 2 or any(
            row.get("event") != "ready" for row in ready
        ):
            raise RuntimeError("expected two independent ready processes")
        manifest["ready"] = ready
        for index, child in enumerate(children):
            peer = ready[1 - index]
            child.send(
                id="exercise",
                command="exercise",
                host="127.0.0.1",
                port=peer["port"],
                expected_peer=peer["node_id"],
                count=50,
            )
        for child in children:
            if child.receive() != {"id": "exercise", "status": "ok", "exchanges": 50}:
                raise RuntimeError("incomplete RPC exchange")
        partial = b"\x00\x20\xa4"
        for config in configs:
            asyncio.run(_expect_disconnect(config.port, partial, eof=False))
            asyncio.run(_expect_disconnect(config.port, partial, eof=True))
    finally:
        close_children(children)
        for path, config in zip(paths, configs, strict=True):
            log = config.state_dir / "events.jsonl"
            if log.exists():
                shutil.copyfile(log, directory / f"{path.stem}.jsonl")
        manifest["exit_codes"] = [child.process.returncode for child in children]
        manifest_file = directory / "manifest.json"
        manifest_file.write_text(
            json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8"
        )
    if manifest["exit_codes"] != [0, 0]:
        raise RuntimeError("node shutdown failed")
    logs = [
        [
            json.loads(line)
            for line in (directory / f"{path.stem}.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        for path in paths
    ]
    manifest.update(_verify(logs), status="passed")
    manifest_file.write_text(
        json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8"
    )
    return directory, manifest


def _write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")


def _write_node_config(path: Path, sections: dict, security: SecurityConfig) -> None:
    lines = []
    for section, entries in {**sections, "security": asdict(security)}.items():
        lines.append(f"[{section}]")
        nested = []
        for key, value in entries.items():
            if isinstance(value, dict):
                nested.append((key, value))
                continue
            if key == "BOOTSTRAP_PEERS":
                items = [
                    "{"
                    + ", ".join(
                        f"{name} = {json.dumps(item)}" for name, item in peer.items()
                    )
                    + "}"
                    for peer in value
                ]
                rendered = "[" + ", ".join(items) + "]"
            else:
                rendered = json.dumps(value, ensure_ascii=False)
            lines.append(f"{key} = {rendered}")
        lines.append("")
        for name, values in nested:
            lines.append(f"[{section}.{name}]")
            for key, value in values.items():
                lines.append(f"{key} = {json.dumps(value, ensure_ascii=False)}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


class ControlError(RuntimeError):
    def __init__(self, port: int, command: str, code: str | None) -> None:
        self.code = code
        detail = f" ({code})" if code else ""
        super().__init__(f"node {port} failed command {command}{detail}")


def _control(
    child: ChildNode,
    command: str,
    *,
    response_timeout: float = COMMAND_TIMEOUT,
    **fields,
) -> dict:
    request_id = uuid4().hex
    child.send(id=request_id, command=command, **fields)
    reply = child.receive(response_timeout)
    if reply.get("id") != request_id or reply.get("status") != "ok":
        code = reply.get("code") if reply.get("id") == request_id else None
        raise ControlError(child.config.port, command, code)
    return reply


def _node_config(
    directory: Path,
    state: Path,
    index: int,
    port: int,
    seed: dict | list[dict] | None,
    *,
    security: SecurityConfig,
    app: dict | None = None,
    transport_impairment: dict | None = None,
    overrides: dict[str, dict] | None = None,
) -> Path:
    profile = ROOT / "configs" / f"pilot-{index % 5 + 1:02}.toml"
    values = tomllib.loads(profile.read_text(encoding="utf-8"))
    values["node"].update(NODE_STATE_DIR=str(state), LISTEN_PORT=port)
    seeds = [seed] if isinstance(seed, dict) else seed or []
    values["dht"]["first_seed"] = not seeds
    values["node"]["BOOTSTRAP_PEERS"] = [
        {"host": "127.0.0.1", "port": peer["port"], "node_id": peer["node_id"]}
        for peer in seeds
    ]
    if app is not None:
        values["app"] = app
    if transport_impairment is not None:
        values["transport"]["impairment"] = transport_impairment
    for section, entries in (overrides or {}).items():
        values.setdefault(section, {}).update(entries)
    path = directory / f"pilot-{index + 1:02}.toml"
    _write_node_config(path, values, security)
    return path


def _snapshot(child: ChildNode) -> dict:
    return _control(child, "snapshot")["snapshot"]


def _contact_ids(snapshot: dict) -> set[str]:
    return {
        entry["node_id"]
        for bucket in snapshot["buckets"]
        for entry in bucket["contacts"]
    }


def _settle(children: list[ChildNode]) -> list[dict]:
    until = monotonic() + 8
    previous = None
    while monotonic() < until:
        snapshots = [_snapshot(child) for child in children]
        contacts = [_contact_ids(snapshot) for snapshot in snapshots]
        if contacts == previous and not any(
            snapshot["pending_observations"] for snapshot in snapshots
        ):
            return snapshots
        previous = contacts
        sleep(0.05)
    raise RuntimeError("routing tables did not settle during the pilot")


def _control_lookups(
    directory: Path,
    children: list[ChildNode],
    ready: list[dict],
    count: int,
    pair_seed: int,
    phase: str,
    *,
    exclude_pairs: frozenset[tuple[str, str]] = frozenset(),
) -> dict:
    pairs = [
        (source, target)
        for source in range(len(children))
        for target in range(len(children))
        if source != target
    ]
    Random(pair_seed).shuffle(pairs)
    successes = attempts = skipped_known = 0
    with (directory / "lookups.jsonl").open("a", encoding="utf-8") as log:
        for source, target in pairs:
            initiator = children[source]
            target_id = ready[target]["node_id"]
            if (ready[source]["node_id"], target_id) in exclude_pairs:
                continue
            snapshot = _snapshot(initiator)
            if target_id in _contact_ids(snapshot):
                skipped_known += 1
                continue
            result = _control(initiator, "lookup_node", target_id=target_id)["lookup"]
            intermediate = next(
                (
                    attempt["discovered_via"]
                    for iteration in result["iterations"]
                    for attempt in iteration["attempts"]
                    if attempt["peer_id"] == target_id and attempt["outcome"] == "ok"
                ),
                None,
            )
            absent = not result["target_known_before"]
            confirmed = (
                absent
                and result["found"]
                and intermediate not in (None, target_id, result["initiator_id"])
                and any(
                    attempt["peer_id"] == intermediate
                    and attempt["outcome"] == "ok"
                    and target_id in attempt["referrals"]
                    for iteration in result["iterations"]
                    for attempt in iteration["attempts"]
                )
            )
            evidence = directory / "initiators" / f"{result['lookup_id']}.json"
            _write_json(evidence, snapshot)
            row = {
                **result,
                "phase": phase,
                "target_absent_before": absent,
                "intermediate_id": intermediate,
                "confirmed_multihop": confirmed,
                "initial_snapshot": evidence.relative_to(directory).as_posix(),
            }
            log.write(json.dumps(row) + "\n")
            attempts += 1
            successes += confirmed
            if successes >= count:
                break
    return {"attempts": attempts, "multihop": successes, "skipped_known": skipped_known}


def run_pilot(
    scheme: str,
    results_root: Path,
    state_root: Path,
    base_port: int | None = None,
) -> tuple[Path, dict]:
    profile = ROOT / "configs" / f"{scheme}.toml"
    lab = tomllib.loads(profile.read_text(encoding="utf-8"))["lab"]
    count = lab["N"]
    port = lab["base_port"] if base_port is None else base_port
    if (
        lab["scheme"] != scheme
        or scheme not in ("star", "ring")
        or not 5 <= count <= 15
    ):
        raise ValueError("invalid pilot configuration")
    if not 1 <= port <= 65536 - count or lab["control_lookups"] < 10:
        raise ValueError("invalid pilot ports or lookup count")

    started = datetime.now(timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + f"-{scheme}-" + uuid4().hex[:8]
    directory = (results_root / run_id).resolve()
    state = (state_root / run_id).resolve()
    if state.is_relative_to(directory) or directory.is_relative_to(state):
        raise ValueError("state and result directories must be separate")
    for name in ("configs", "initiators", "logs"):
        (directory / name).mkdir(parents=True)
    manifest = {
        "run_id": run_id,
        "started_utc": started.isoformat(),
        "time_base": "UTC",
        "scenario": "I02 DHT pilot",
        "scheme": scheme,
        "N": count,
        "lab": {**lab, "base_port": port},
        "k": K_BUCKET_SIZE,
        "ALPHA": ALPHA,
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "package_version": version("p2p-overlay"),
        "source_sha256": _source_digest(),
        "status": "failed",
        "start_order": [],
    }
    children = []
    ready = []
    authority = RunAuthority()
    try:
        for index in range(count):
            seed = None if index == 0 else ready[0 if scheme == "star" else index - 1]
            label = f"pilot-{index + 1:02}"
            path = _node_config(
                directory / "configs",
                state / label,
                index,
                port + index,
                seed,
                security=authority.config,
            )
            child = ChildNode(
                path, load_config(path), directory / "logs" / f"{label}.stderr.log"
            )
            children.append(child)
            peer = child.receive_ready(authority)
            if peer.get("event") != "ready" or peer["port"] != port + index:
                raise RuntimeError("pilot node is not ready")
            ready.append(peer)
            manifest["start_order"].append(
                {
                    **peer,
                    "seed_id": seed["node_id"] if seed else None,
                    "config": path.relative_to(directory).as_posix(),
                    "ready_utc": datetime.now(timezone.utc).isoformat(),
                }
            )
            if index + 1 < count:
                sleep(lab["start_interval_ms"] / 1000)
        del authority
        if (
            len({peer["pid"] for peer in ready}) != count
            or len({peer["node_id"] for peer in ready}) != count
        ):
            raise RuntimeError("expected independent nodes with distinct identities")

        before = _settle(children)
        _write_json(directory / "routing-before.json", before)
        manifest["initial_incomplete"] = sum(
            snapshot["contact_count"] < count - 1 for snapshot in before
        )
        if not manifest["initial_incomplete"] or any(
            not item["contact_count"] for item in before[1:]
        ):
            raise RuntimeError(
                "pilot has no unknown targets or a join left an empty routing table"
            )
        manifest["normal"] = _control_lookups(
            directory,
            children,
            ready,
            lab["control_lookups"],
            lab["pair_seed"],
            "normal",
        )
        _write_json(directory / "routing-before-seed-stop.json", _settle(children))
        children[0].close()
        if children[0].process.returncode != 0:
            raise RuntimeError("seed did not stop cleanly")
        manifest["seed_stopped_utc"] = datetime.now(timezone.utc).isoformat()
        manifest["without_seed"] = _control_lookups(
            directory,
            children[1:],
            ready[1:],
            1,
            lab["pair_seed"],
            "without_seed",
        )
        _write_json(directory / "routing-after.json", _settle(children[1:]))
        if (
            manifest["normal"]["multihop"] < lab["control_lookups"]
            or not manifest["without_seed"]["multihop"]
        ):
            raise RuntimeError("not enough confirmed multihop searches")
    finally:
        close_children(children)
        for child in children:
            log = child.config.state_dir / "events.jsonl"
            if log.exists():
                shutil.copyfile(
                    log, directory / "logs" / f"{child.config.state_dir.name}.jsonl"
                )
        manifest["exit_codes"] = [child.process.returncode for child in children]
        _write_json(directory / "manifest.json", manifest)
    if any(manifest["exit_codes"]):
        raise RuntimeError("pilot node shutdown failed")
    for path in (directory / "logs").glob("*.jsonl"):
        _verify_tls(
            [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        )
    manifest["tls_version"] = "TLSv1.3"
    manifest["status"] = "passed"
    _write_json(directory / "manifest.json", manifest)
    return directory, manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--ports", type=int, nargs=2)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--pilot", choices=("star", "ring", "both"))
    modes.add_argument("--stand", choices=("star", "ring", "tree", "multi-seed", "all"))
    modes.add_argument("--experiments", action="store_true")
    parser.add_argument(
        "--fault",
        choices=("all", "seed", "holder", "candidate", "relay"),
        default="all",
    )
    parser.add_argument("--base-port", type=int)
    parser.add_argument("--file-repetitions", type=int, default=5)
    args = parser.parse_args()
    if args.experiments:
        from .experiments import run_experiments

        print(
            run_experiments(
                args.results,
                args.state,
                args.base_port or 19701,
                file_repetitions=args.file_repetitions,
            )
        )
        return
    if args.stand:
        from .stand import run_series

        directory = run_series(
            args.stand, args.fault, args.results, args.state, args.base_port
        )
        print(f"I07 passed: {directory}")
        return
    if args.pilot:
        schemes = ("star", "ring") if args.pilot == "both" else (args.pilot,)
        for scheme in schemes:
            directory, manifest = run_pilot(
                scheme, args.results, args.state, args.base_port
            )
            print(
                f"{scheme}: {manifest['normal']['multihop']} multihop + "
                f"{manifest['without_seed']['multihop']} without seed, results: {directory}"
            )
        return
    directory, manifest = run_demo(
        args.results, args.state, tuple(args.ports) if args.ports else None
    )
    print(
        f"{manifest['rpc_exchanges']} RPC, {manifest['frames']} frames, results: {directory}"
    )


if __name__ == "__main__":
    main()
