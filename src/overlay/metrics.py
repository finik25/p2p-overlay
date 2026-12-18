"""Structured transport events shared by the demo and its acceptance checks."""

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from threading import Lock
from time import monotonic_ns


class Events:
    def __init__(self, path: Path, node_id: bytes, level: str) -> None:
        self.node_id = node_id.hex()[:12]
        self.level = logging.getLevelNamesMapping()[level]
        self.file = path.open("a", encoding="utf-8", buffering=1)
        self._lock = Lock()

    def emit(
        self, event: str, *, level: str = "INFO", direction: str = "local", **fields
    ) -> None:
        if logging.getLevelNamesMapping()[level] < self.level:
            return
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "monotonic_ns": monotonic_ns(),
            "level": level,
            "node_id": self.node_id,
            "event": event,
            "direction": direction,
            **fields,
        }
        with self._lock:
            self.file.write(json.dumps(record, ensure_ascii=True) + "\n")

    def close(self) -> None:
        with self._lock:
            self.file.close()

    def record(self, event: str, key: bytes, **fields) -> None:
        self.emit(event, key=key.hex(), **fields)

    def tunnel(self, event: str, tunnel_id: bytes, **fields) -> None:
        self.emit(event, tunnel_id=tunnel_id.hex(), **fields)

    def lookup_reply_held(self, source: bytes, target: bytes) -> None:
        self.emit("lookup_reply_held", source_id=source.hex(), target_id=target.hex())

    def file_transfer(
        self, event: str, sender_id: bytes, file_id: bytes, **fields
    ) -> None:
        self.emit(event, sender_id=sender_id.hex(), file_id=file_id.hex(), **fields)

    def impairment(
        self, event: str, connection_id: str, direction: str, **fields
    ) -> None:
        """Record model parameters and per-segment impairment outcomes."""
        self.emit(event, connection_id=connection_id, direction=direction, **fields)


class RelayMarker:
    """Local measurement of transit bytes after removal of hop TLS."""

    def __init__(self, marker: bytes) -> None:
        if not 2 <= len(marker) <= 128:
            raise ValueError("invalid relay marker length")
        self.marker = marker
        self.tails: dict[tuple[bytes, bytes], bytes] = {}
        self.counts: dict[str, dict[str, int]] = {}

    def observe(self, tunnel_id: bytes, peer_id: bytes, data: bytes) -> None:
        key = (tunnel_id, peer_id)
        combined = self.tails.get(key, b"") + data
        self.tails[key] = combined[-(len(self.marker) - 1) :]
        counts = self.counts.setdefault(tunnel_id.hex(), {"bytes": 0, "matches": 0})
        counts["bytes"] += len(data)
        counts["matches"] += combined.count(self.marker)
