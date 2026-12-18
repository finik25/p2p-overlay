import json
from pathlib import Path
import socket
import subprocess
import sys


def test_two_processes_run_the_documented_demo(tmp_path):
    with socket.socket() as first, socket.socket() as second:
        for sock in (first, second):
            sock.bind(("127.0.0.1", 0))
        ports = [str(sock.getsockname()[1]) for sock in (first, second)]
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "lab.runner",
            "--results",
            str(tmp_path / "results"),
            "--state",
            str(tmp_path / "state"),
            "--ports",
            *ports,
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=35,
    )
    assert result.returncode == 0, result.stderr
    (manifest_file,) = (tmp_path / "results").glob("*/manifest.json")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    assert manifest["rpc_exchanges"] == 100
    assert manifest["frames"] == 200
    assert manifest["tls_version"] == "TLSv1.3"
    assert len({node["pid"] for node in manifest["ready"]}) == 2
    assert len({node["node_id"] for node in manifest["ready"]}) == 2
    assert {node["port"] for node in manifest["ready"]} == set(map(int, ports))
    assert manifest["exit_codes"] == [0, 0]
    for path in manifest_file.parent.glob("*.jsonl"):
        rows = [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]
        assert {row["direction"] for row in rows if row["event"] == "frame_sent"} == {
            "in",
            "out",
        }
        assert sum(row["event"] == "connection_accepted" for row in rows) >= 2
        assert {
            row["tls_version"] for row in rows if row["event"] == "tls_handshake"
        } == {"TLSv1.3"}
        for row in rows:
            assert {"time", "level", "node_id", "direction"} <= row.keys()
            assert "payload" not in row
    assert not list(manifest_file.parent.rglob("*.pem"))
    assert len(list((tmp_path / "state").rglob("key.pem"))) == 2
    for port in ports:
        with socket.socket() as sock:
            assert sock.connect_ex(("127.0.0.1", int(port))) != 0
