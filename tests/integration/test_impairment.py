import json

from lab.scenarios import run_impairment_comparison, run_tunnel_scenario


def test_baseline_delay_and_loss_profiles_deliver_dht_text_and_files(
    tmp_path,
    free_listener_range,
):
    directory, summary = run_impairment_comparison(
        tmp_path / "results",
        tmp_path / "state",
        free_listener_range(21),
    )
    assert summary["status"] == "passed"
    assert set(summary["variants"]) == {"baseline", "delay_only", "loss_only"}
    baseline = summary["variants"]["baseline"]
    delay = summary["variants"]["delay_only"]
    loss = summary["variants"]["loss_only"]
    assert baseline["impairment"]["attempt_count"] == 0
    assert delay["impairment"]["delay_event_count"] > 0
    assert delay["impairment"]["drop_count"] == 0
    assert loss["impairment"]["drop_count"] > 0
    for evidence in summary["variants"].values():
        manifest_path = tmp_path / "results" / evidence["manifest"] / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["text"]["status"] == "delivered"
        assert manifest["dht"]["lookup"]["rpc_count"] > 0
        assert manifest["dht"]["find_value"]["matched"]
        assert len(manifest["samples"]) == 3
        assert all(
            sum(sample["retries"].values()) >= 1 for sample in manifest["samples"]
        )
    assert (directory / "summary.json").exists()


def test_extreme_loss_on_active_relay_degrades_and_rebuilds_route(
    tmp_path, free_listener_range
):
    _, manifest = run_tunnel_scenario(
        tmp_path / "results",
        tmp_path / "state",
        free_listener_range(7),
        impair_relay=True,
    )
    assert manifest["status"] == "passed"
    assert manifest["injected_failure"]["type"] == "extreme_outbound_loss"
    assert manifest["initial_states"] == [
        "BUILDING",
        "ACTIVE",
        "DEGRADED",
        "CLOSING",
        "DEAD",
    ]
    assert manifest["replacement"]["state"] == "ACTIVE"
    assert (
        manifest["injected_failure"]["node_id"] not in manifest["replacement"]["route"]
    )
    assert manifest["impairment_events"]["drops"] > 0
    assert manifest["impairment_events"]["exhausted"] > 0
