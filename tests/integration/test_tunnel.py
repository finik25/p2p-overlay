import json
from pathlib import Path
import subprocess
import sys


def test_duplex_tunnel_rebuilds_after_relay_process_is_killed(
    tmp_path, free_listener_range
):
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "lab.scenarios",
            "--base-port",
            str(free_listener_range(7)),
            "--results",
            str(tmp_path / "results"),
            "--state",
            str(tmp_path / "state"),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert result.returncode == 0, result.stderr
    (manifest_file,) = (tmp_path / "results").glob("*/manifest.json")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    assert len({peer["pid"] for peer in manifest["nodes"]}) == 7
    assert manifest["before"]["bytes_each_direction"] > 65_560
    assert (
        manifest["after"]["bytes_each_direction"]
        == manifest["before"]["bytes_each_direction"]
    )
    initial, replacement = manifest["initial"], manifest["replacement"]
    assert initial["tunnel_id"] != replacement["tunnel_id"]
    assert manifest["injected_failure"]["node_id"] in initial["route"]
    assert manifest["injected_failure"]["node_id"] not in replacement["route"]
    assert manifest["initial_states"] == [
        "BUILDING",
        "ACTIVE",
        "DEGRADED",
        "CLOSING",
        "DEAD",
    ]
    assert len(initial["route"]) >= 5 and len(replacement["route"]) >= 5
    assert sum(code != 0 for code in manifest["exit_codes"]) == 1
    for log in (manifest_file.parent / "logs").glob("*.jsonl"):
        handshakes = set()
        for row in map(json.loads, log.read_text(encoding="utf-8").splitlines()):
            if row["event"] == "tls_handshake":
                assert row["tls_version"] == "TLSv1.3"
                handshakes.add(row["connection_id"])
            if row["event"] in ("frame_sent", "frame_received") and row[
                "type"
            ].startswith("TUNNEL_"):
                assert row["connection_id"] in handshakes
