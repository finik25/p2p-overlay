import json
from pathlib import Path
import subprocess
import sys

from overlay.security.certificates import Admission


def test_message_delivered_on_three_relays_then_deduplicated_after_failure_and_restart(
    tmp_path, free_listener_range
):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "lab.message_scenario",
            "--base-port",
            str(free_listener_range(7)),
            "--results",
            str(tmp_path / "results"),
            "--state",
            str(tmp_path / "state"),
        ],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert result.returncode == 0, result.stderr
    (manifest,) = (tmp_path / "results").glob("*/manifest.json")
    data = json.loads(manifest.read_text())
    assert data["status"] == "passed"
    assert len(set(data["initial"]["route"])) == 5
    assert len(data["relay_checks"]) == 3
    assert all(
        value["bytes"] > 0 and value["matches"] == 0
        for value in data["relay_checks"].values()
    )
    assert data["delivered"]["status"] == "delivered"
    assert data["recovery"]["attempt"] >= 2
    assert data["recovery"]["tunnel_id"] != data["recovery"]["previous_tunnel_id"]
    assert data["recovery"]["status"] == data["after_restart"]["status"] == "duplicate"
    assert data["recovery"]["message_id"] == data["after_restart"]["message_id"]
    assert data["recovery"]["session_id"] != data["after_restart"]["session_id"]
    assert not list(manifest.parent.rglob("*.pem"))
    logs = b"\n".join(
        path.read_bytes() for path in (manifest.parent / "logs").iterdir()
    )
    for private_text in (
        data["marker"].encode(),
        b"I06 recovery text",
        b"BEGIN PRIVATE KEY",
        b"TRAFFIC_SECRET_0 ",
    ):
        assert private_text not in logs
    for admission_path in (tmp_path / "state").rglob("admission.cbor"):
        ticket = Admission.decode(admission_path.read_bytes()).ticket
        if ticket in logs or ticket.hex().encode() in logs:
            raise AssertionError("admission ticket in node logs")
