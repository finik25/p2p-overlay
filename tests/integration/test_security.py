import json

from lab.runner import ChildNode, _control, _node_config, _settle, _verify_tls
from overlay.config import load_config


def test_independent_nodes_run_every_dht_rpc_over_mutual_tls(
    tmp_path,
    run_authority,
    monkeypatch,
    free_listener_range,
):
    state = tmp_path / "state"
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    keylog = artifacts / "keylog-must-stay-absent"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))

    children = []
    ready = []
    base = free_listener_range(4)
    try:
        for index, port in enumerate(range(base, base + 4)):
            path = _node_config(
                artifacts,
                state / f"node-{index}",
                index,
                port,
                ready[index - 1] if index else None,
                security=run_authority.config,
            )
            child = ChildNode(
                path, load_config(path), artifacts / f"node-{index}.stderr.log"
            )
            children.append(child)
            ready.append(child.receive_ready(run_authority))
        _settle(children)
        assert len({peer["pid"] for peer in ready}) == len(children)
        owner = children[-1]
        publication = _control(owner, "publish_record")
        acknowledgements = publication["replication"]["acknowledgements"]
        assert publication["replication"]["success"] and len(acknowledgements) == 3
        reader = next(
            child
            for child, peer in zip(children, ready, strict=True)
            if peer["node_id"] not in acknowledgements
        )
        result = _control(reader, "get_record", key=publication["key"])
        assert result["record"] == publication["record"]
    finally:
        for child in children:
            child.close()

    assert all(child.process.returncode == 0 for child in children)
    inbound, outbound = set(), set()
    members = {peer["node_id"] for peer in ready}
    sensitive_markers = ("BEGIN PRIVATE KEY", "CLIENT_RANDOM", "TRAFFIC_SECRET")
    for child in children:
        raw = (child.config.state_dir / "events.jsonl").read_text(encoding="utf-8")
        assert not any(marker in raw for marker in sensitive_markers)
        rows = [json.loads(line) for line in raw.splitlines()]
        _verify_tls(rows)
        for row in rows:
            if row["event"] == "tls_handshake":
                assert row["peer_id"] in members and row["tls_version"] == "TLSv1.3"
            if row["event"] == "frame_received":
                (inbound if row["direction"] == "in" else outbound).add(row["type"])
    assert {
        "PING",
        "FIND_NODE_REQUEST",
        "STORE_REQUEST",
        "FIND_VALUE_REQUEST",
    } <= inbound
    assert {
        "PONG",
        "FIND_NODE_RESPONSE",
        "STORE_RESPONSE",
        "FIND_VALUE_RESPONSE",
    } <= outbound
    assert not keylog.exists()
    assert not list(artifacts.rglob("*.pem"))
    assert not list(artifacts.rglob("admission.cbor"))
    assert len(list(state.rglob("key.pem"))) == 4
