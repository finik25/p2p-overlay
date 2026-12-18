import json
import tomllib

import pytest

from lab.runner import ROOT, close_children
from lab.stand import RejectedRun, cold_run, run_series


def test_interrupt_after_enrollment_reaps_all_owned_processes(
    tmp_path, free_listener_range, monkeypatch
):
    from lab.runner import ChildNode

    children = []
    receive = ChildNode.receive_ready

    def interrupt(child, authority):
        ready = receive(child, authority)
        assert ready["pid"] == child.process.pid
        children.append(child)
        if len(children) == 3:
            raise KeyboardInterrupt
        return ready

    monkeypatch.setattr(ChildNode, "receive_ready", interrupt)
    run = tmp_path / "run"
    with pytest.raises(KeyboardInterrupt):
        cold_run(
            "star",
            "seed",
            run,
            tmp_path / "state",
            free_listener_range(15),
            tomllib.loads((ROOT / "configs/star.toml").read_text()),
        )
    assert all(
        c.process.poll() is not None and not c.reader.is_alive() for c in children
    )
    assert json.loads((run / "manifest.json").read_text())["cleanup_ok"]


def test_cleanup_visits_siblings_after_error():
    closed = []

    class Child:
        def close(self):
            closed.append(self)
            if len(closed) == 1:
                raise OSError("close failed")

    children = [Child(), Child()]
    with pytest.raises(ExceptionGroup):
        close_children(children)
    assert closed == children


@pytest.mark.parametrize("fault", ["candidate", "holder", "relay"])
def test_independent_failure_and_process_cleanup(tmp_path, free_listener_range, fault):
    directory = run_series(
        "star", fault, tmp_path / "results", tmp_path / "state", free_listener_range(15)
    )
    summary = json.loads((directory / "summary.json").read_text())
    run = directory / summary["attempts"][-1]["path"]
    manifest = json.loads((run / "manifest.json").read_text())
    result = manifest["injection"]
    assert result["type"] == fault
    assert manifest["cleanup_ok"] and manifest["exit_codes"].count(0) == 14
    victim = result["victim"]
    assert result["stop"]["pid"] == next(
        p["pid"] for p in manifest["start_order"] if p["node_id"] == victim
    )
    if fault == "candidate":
        trace = result["lookup"]
        assert trace["found"] and trace["target_id"] == result["held"]["target_id"]
        assert any(
            a["peer_id"] == victim and a["outcome"] != "ok"
            for it in trace["iterations"]
            for a in it["attempts"]
        )
    elif fault == "holder":
        holders = result["publication"]["replication"]["acknowledgements"]
        assert (
            len(set(holders)) == 3
            and victim in holders
            and result["reader"] not in holders
        )
        assert result["recovered_record"] == result["publication"]["record"]
    else:
        assert (
            result["delivery"]["status"] == "duplicate"
            and victim not in result["replacement"]["route"]
        )
        assert result["held"]["tunnel_id"] != result["delivery"]["tunnel_id"]


def test_unready_deadline_records_failure_and_releases_all_listeners(
    tmp_path, free_listener_range
):
    profile = tomllib.loads((ROOT / "configs/star.toml").read_text())
    profile["stand"]["readiness_deadline_s"] = 0
    run = tmp_path / "run"
    with pytest.raises(RejectedRun, match="readiness_deadline"):
        cold_run(
            "star", "seed", run, tmp_path / "state", free_listener_range(15), profile
        )
    manifest = json.loads((run / "manifest.json").read_text())
    assert manifest["status"] == "failed" and manifest["reason"] == "readiness_deadline"
    assert manifest["cleanup_ok"] and manifest["exit_codes"] == [0] * 15


def test_rejected_attempt_restarts_with_separate_work_and_records_cause(
    tmp_path, monkeypatch
):
    paths = []

    def run(scheme, fault, directory, state, port, profile):
        paths.append((directory, state))
        if len(paths) == 1:
            raise RejectedRun("insufficient unknown targets")
        return {
            "incomplete": 15,
            "control": {"multihop": 30},
            "readiness": {"elapsed_s": 17},
        }

    monkeypatch.setattr("lab.stand.cold_run", run)
    directory = run_series("tree", "seed", tmp_path / "results", tmp_path / "state")
    attempts = json.loads((directory / "summary.json").read_text())["attempts"]
    assert len(paths) == 2 and paths[0][0] != paths[1][0] and paths[0][1] != paths[1][1]
    assert (
        attempts[0]["reason"] == "insufficient unknown targets"
        and attempts[1]["status"] == "passed"
    )
