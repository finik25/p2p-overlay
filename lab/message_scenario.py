"""Check I06 text delivery, ACK loss, relay failure and receiver restart."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
from time import monotonic, sleep
from uuid import uuid4

from .runner import (
    ROOT,
    ChildNode,
    RunAuthority,
    close_children,
    _control,
    _node_config,
    _settle,
    _source_digest,
    _write_json,
)
from .scenarios import _events
from overlay.config import load_config


TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
LOOPBACK = r"\Device\NPF_Loopback"
MARKER = "I06-loopback-control-682ddc2b5f132399"


def _capture_delivery(
    ports,
    directory,
    deliver,
    *,
    text=MARKER,
    filename="messages-loopback.pcapng",
):
    marker = text.encode("utf-8")
    if not marker:
        raise ValueError("capture requires a nonempty phrase")
    tshark = shutil.which("tshark") or str(TSHARK)
    path = directory / filename
    capture_filter = "tcp and (" + " or ".join(f"port {port}" for port in ports) + ")"
    command = [
        tshark,
        "-i",
        LOOPBACK,
        "-f",
        capture_filter,
        "-a",
        "duration:6",
        "-w",
        str(path),
    ]
    log_path = path.with_suffix(".tshark.log")
    with log_path.open("wb") as log:
        capture = subprocess.Popen(command, stdout=log, stderr=log)
        try:
            until = monotonic() + 4
            while not path.exists():
                if capture.poll() is not None or monotonic() >= until:
                    raise RuntimeError(
                        f"loopback capture did not start, see {log_path}"
                    )
                sleep(0.05)
            sleep(0.25)
            delivery = deliver()
            if capture.wait(timeout=10) != 0:
                raise RuntimeError(f"loopback capture failed, see {log_path}")
        finally:
            if capture.poll() is None:
                capture.terminate()
                capture.wait(timeout=5)
    packet_check = subprocess.run(
        [
            tshark,
            "-r",
            str(path),
            "-Y",
            "tcp.len > 0",
            "-T",
            "fields",
            "-e",
            "tcp.stream",
            "-e",
            "tcp.srcport",
            "-e",
            "tcp.seq",
            "-e",
            "tcp.payload",
        ],
        capture_output=True,
        check=True,
        timeout=10,
    )
    segments = defaultdict(list)
    count = 0
    for line in packet_check.stdout.decode("ascii").splitlines():
        stream, port, sequence, payload = line.split("\t")
        if payload:
            segments[stream, port].append((int(sequence), bytes.fromhex(payload)))
            count += 1
    matches = 0
    for chunks in segments.values():
        end = 0
        data = bytearray()
        for sequence, payload in sorted(chunks):
            if sequence > end:
                matches += data.count(marker)
                data.clear()
                end = sequence
            data.extend(payload[max(0, end - sequence) :])
            end = max(end, sequence + len(payload))
        matches += data.count(marker)
    if not count or matches:
        raise RuntimeError("empty capture or leaked plaintext marker")
    return delivery, {
        "file": path.name,
        "command": command,
        "tcp_data_packets": count,
        "marker_matches": matches,
    }


def run_messages(results: Path, state: Path, base_port: int, *, capture: bool = False):
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-messages-"
        + uuid4().hex[:8]
    )
    directory = (results / run_id).resolve()
    work = (state / run_id).resolve()
    if directory.is_relative_to(work) or work.is_relative_to(directory):
        raise ValueError("state and result directories must be separate")
    for name in ("configs", "logs"):
        (directory / name).mkdir(parents=True)
    manifest = {
        "status": "failed",
        "run_id": run_id,
        "marker": MARKER,
        "source_sha256": _source_digest(),
    }
    authority = RunAuthority()
    children, ready = [], []
    try:
        for index in range(7):
            config = _node_config(
                directory / "configs",
                work / f"node-{index}",
                index,
                base_port + index,
                ready[0] if ready else None,
                security=authority.config,
            )
            child = ChildNode(
                config,
                load_config(config),
                directory / "logs" / f"node-{index}.stderr.log",
                test_mode="--message-test",
            )
            children.append(child)
            ready.append(child.receive_ready(authority))
        _settle(children)
        nodes = {
            peer["node_id"]: child for peer, child in zip(ready, children, strict=True)
        }
        origin, receiver = children[0], children[-1]
        destination = ready[-1]["node_id"]
        manifest["nodes"] = ready

        def deliver():
            initial = _control(origin, "build_tunnel", destination=destination)[
                "tunnel"
            ]
            if not any(
                row["event"] == "e2e_handshake"
                and row["tunnel_id"] == initial["tunnel_id"]
                and row["peer_id"] == destination
                for row in _events(origin)
            ):
                raise RuntimeError("facade returned before E2E authentication")
            manifest["initial"] = initial
            for relay in initial["route"][1:-1]:
                _control(nodes[relay], "observe_marker", marker=MARKER)
            return _control(
                origin, "send_via_tunnel", tunnel_id=initial["tunnel_id"], text=MARKER
            )["delivery"]

        if capture:
            delivery, capture_result = _capture_delivery(
                [peer["port"] for peer in ready], directory, deliver
            )
            manifest["capture"] = capture_result
        else:
            delivery = deliver()
        initial = manifest["initial"]
        relays = initial["route"][1:-1]
        counts = {
            relay: _control(nodes[relay], "marker_counts")["counts"][
                initial["tunnel_id"]
            ]
            for relay in relays
        }
        if not all(row["bytes"] > 0 and row["matches"] == 0 for row in counts.values()):
            raise RuntimeError("relay plaintext check failed")
        manifest["relay_checks"] = counts
        manifest["delivered"] = delivery
        first = _control(receiver, "message_history")["history"]["incoming"]
        if first != [
            {
                "sender_id": ready[0]["node_id"],
                "message_id": delivery["message_id"],
                "text": MARKER,
            }
        ]:
            raise RuntimeError("control marker did not reach destination history")

        second = _control(origin, "build_tunnel", destination=destination)["tunnel"]
        _control(receiver, "hold_next_ack")
        origin.send(
            id="recover",
            command="send_via_tunnel",
            tunnel_id=second["tunnel_id"],
            text="I06 recovery text",
        )
        deadline = monotonic() + 8
        while not any(
            e["event"] == "ack_held" and e["tunnel_id"] == second["tunnel_id"]
            for e in _events(receiver)
        ):
            if monotonic() >= deadline:
                raise RuntimeError(
                    "destination did not commit before failure injection"
                )
            sleep(0.025)
        killed = second["route"][2]
        victim = nodes[killed]
        if victim.process.poll() is not None:
            raise RuntimeError("relay already stopped")
        victim.terminate_enrolled()
        recovered = origin.receive()
        if recovered.get("status") != "ok":
            raise RuntimeError(
                f"unconfirmed application delivery after relay failure: {recovered}"
            )
        new_delivery = recovered["delivery"]
        history = _control(receiver, "message_history")["history"]["incoming"]
        if (
            new_delivery["status"] != "duplicate"
            or new_delivery["tunnel_id"] == second["tunnel_id"]
            or sum(item["message_id"] == new_delivery["message_id"] for item in history)
            != 1
        ):
            raise RuntimeError("retry did not preserve the committed message identity")
        manifest["recovery"] = {
            "failed_relay": killed,
            "previous_tunnel_id": second["tunnel_id"],
            **new_delivery,
        }

        receiver.close()
        config = directory / "configs" / "pilot-07.toml"
        restarted = ChildNode(
            config,
            load_config(config),
            directory / "logs" / "receiver-restarted.stderr.log",
        )
        children.append(restarted)
        if restarted.receive_ready(authority)["node_id"] != destination:
            raise RuntimeError("receiver lost its persisted identity")
        replay = _control(
            origin,
            "send_text",
            destination=destination,
            text="I06 recovery text",
            message_id=new_delivery["message_id"],
        )["delivery"]
        after = _control(restarted, "message_history")["history"]["incoming"]
        if (
            replay["status"] != "duplicate"
            or replay["session_id"] == new_delivery["session_id"]
            or history != after
        ):
            raise RuntimeError("message deduplication changed after restart")
        manifest["after_restart"] = replay
        manifest["status"] = "passed"
    finally:
        close_children(children)
        for child in children:
            log = child.config.state_dir / "events.jsonl"
            if log.exists():
                shutil.copyfile(
                    log, directory / "logs" / f"{child.config.state_dir.name}.jsonl"
                )
        _write_json(directory / "manifest.json", manifest)
    return directory, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--base-port", type=int, default=9501)
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    directory, _ = run_messages(
        args.results, args.state, args.base_port, capture=args.capture
    )
    print(f"I06 delivered, rebuilt, and deduplicated after restart: {directory}")


if __name__ == "__main__":
    main()
