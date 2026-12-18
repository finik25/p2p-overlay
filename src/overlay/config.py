"""TOML configuration for a local overlay node."""

from dataclasses import dataclass
from pathlib import Path
import tomllib

from .protocol.frame import (
    FILE_CHUNK_BYTES,
    MAX_FILE_BYTES,
    MAX_FRAME_PAYLOAD,
    MAX_TUNNEL_HOPS,
    PROTOCOL_VERSION,
)
from .security.identity import NODE_ID_BYTES
from .transport.impairment import ImpairmentConfig


NODE_ID_BITS = NODE_ID_BYTES * 8
K_BUCKET_SIZE = 3
ALPHA = 3
REPLICATION_FACTOR = 3


@dataclass(frozen=True, slots=True)
class Seed:
    host: str
    port: int
    node_id: bytes

    def __post_init__(self) -> None:
        if (
            self.host != "127.0.0.1"
            or type(self.port) is not int
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("invalid bootstrap endpoint")
        if type(self.node_id) is not bytes or len(self.node_id) != NODE_ID_BYTES:
            raise ValueError("invalid bootstrap NodeID")


@dataclass(frozen=True, slots=True)
class DhtConfig:
    first_seed: bool
    NODE_ID_BITS: int = NODE_ID_BITS
    K_BUCKET_SIZE: int = K_BUCKET_SIZE
    ALPHA: int = ALPHA
    lookup_timeout_ms: int = 4000
    REPLICATION_FACTOR: int = REPLICATION_FACTOR
    ttl_s: int = 240
    republish_s: int = 100
    refresh_s: int = 60
    cleanup_s: int = 10

    def __post_init__(self) -> None:
        limits = {
            "NODE_ID_BITS": (NODE_ID_BITS, NODE_ID_BITS),
            "K_BUCKET_SIZE": (1, K_BUCKET_SIZE),
            "ALPHA": (1, ALPHA),
            "REPLICATION_FACTOR": (1, REPLICATION_FACTOR),
        }
        for field, (minimum, maximum) in limits.items():
            value = getattr(self, field)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"invalid DHT setting {field}")
        if type(self.first_seed) is not bool:
            raise ValueError("invalid first_seed")
        if (
            type(self.lookup_timeout_ms) is not int
            or not 1 <= self.lookup_timeout_ms <= 15_000
        ):
            raise ValueError("invalid lookup timeout")
        if type(self.ttl_s) is not int or not 120 <= self.ttl_s <= 300:
            raise ValueError("invalid record TTL")
        if (
            type(self.republish_s) is not int
            or not 1 <= self.republish_s <= self.ttl_s / 2
        ):
            raise ValueError("republish interval must be at most half the TTL")
        for field in ("refresh_s", "cleanup_s"):
            value = getattr(self, field)
            if type(value) is not int or value < 1:
                raise ValueError(f"invalid maintenance interval {field}")


@dataclass(frozen=True, slots=True)
class TransportConfig:
    PROTOCOL_VERSION: int = PROTOCOL_VERSION
    MAX_FRAME_PAYLOAD: int = MAX_FRAME_PAYLOAD
    CONNECT_TIMEOUT_MS: int = 3000
    READ_TIMEOUT_MS: int = 5000
    PING_TIMEOUT_MS: int = 5000
    WRITE_TIMEOUT_MS: int = 5000
    handshake_timeout_ms: int = 5000
    max_connections: int = 64
    max_pending_rpc: int = 64
    impairment: ImpairmentConfig = ImpairmentConfig()

    def __post_init__(self) -> None:
        limits = {
            "PROTOCOL_VERSION": (PROTOCOL_VERSION, PROTOCOL_VERSION),
            "MAX_FRAME_PAYLOAD": (1, MAX_FRAME_PAYLOAD),
            "CONNECT_TIMEOUT_MS": (1, 120_000),
            "READ_TIMEOUT_MS": (1, 120_000),
            "PING_TIMEOUT_MS": (1, 120_000),
            "WRITE_TIMEOUT_MS": (1, 120_000),
            "handshake_timeout_ms": (1, 120_000),
            "max_connections": (1, 1024),
            "max_pending_rpc": (1, 1024),
        }
        for name, (minimum, maximum) in limits.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"invalid transport setting {name}")
        if not isinstance(self.impairment, ImpairmentConfig):
            raise ValueError("invalid transport impairment setting")


@dataclass(frozen=True, slots=True)
class SecurityConfig:
    run_id: str
    authority_public_key: str

    def __post_init__(self) -> None:
        for field, size in (("run_id", 16), ("authority_public_key", 32)):
            value = getattr(self, field)
            if (
                type(value) is not str
                or len(value) != size * 2
                or len(bytes.fromhex(value)) != size
            ):
                raise ValueError(f"invalid security setting {field}")


@dataclass(frozen=True, slots=True)
class TunnelConfig:
    relay_count: int = 3
    max_hops: int = 6
    ttl_s: int = 120
    pool_size: int = 1
    heartbeat_s: int = 2
    missed_heartbeats: int = 2
    build_timeout_s: int = 10

    def __post_init__(self) -> None:
        limits = {
            "relay_count": (3, MAX_TUNNEL_HOPS - 1),
            "max_hops": (4, MAX_TUNNEL_HOPS),
            "ttl_s": (1, 3600),
            "pool_size": (1, 1),
            "heartbeat_s": (1, 60),
            "missed_heartbeats": (1, 10),
            "build_timeout_s": (1, 120),
        }
        for field, (minimum, maximum) in limits.items():
            value = getattr(self, field)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"invalid tunnel setting {field}")
        if self.relay_count + 1 > self.max_hops:
            raise ValueError("relay count exceeds tunnel hop limit")


@dataclass(frozen=True, slots=True)
class AppConfig:
    files_enabled: bool = True
    chunk_bytes: int = FILE_CHUNK_BYTES
    max_file_bytes: int = MAX_FILE_BYTES
    incomplete_timeout_s: int = 120
    temp_quota_bytes: int = 2 * MAX_FILE_BYTES
    max_active_files: int = 8

    def __post_init__(self) -> None:
        if type(self.files_enabled) is not bool:
            raise ValueError("invalid files_enabled")
        for field, low, high in (
            ("chunk_bytes", FILE_CHUNK_BYTES, FILE_CHUNK_BYTES),
            ("max_file_bytes", 0, MAX_FILE_BYTES),
            ("incomplete_timeout_s", 1, 86_400),
            ("temp_quota_bytes", 0, 64 * MAX_FILE_BYTES),
            ("max_active_files", 1, 1024),
        ):
            value = getattr(self, field)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"invalid app setting {field}")


@dataclass(frozen=True, slots=True)
class NodeConfig:
    state_dir: Path
    port: int
    transport: TransportConfig
    host: str = "127.0.0.1"
    log_level: str = "INFO"
    bootstrap_peers: tuple[Seed, ...] = ()
    dht: DhtConfig | None = None
    security: SecurityConfig | None = None
    tunnel: TunnelConfig = TunnelConfig()
    app: AppConfig = AppConfig()

    def __post_init__(self) -> None:
        if (
            self.host != "127.0.0.1"
            or type(self.port) is not int
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("a loopback host and a valid TCP port are required")
        if self.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            raise ValueError("invalid log level")
        if self.dht is None:
            if self.bootstrap_peers:
                raise ValueError("bootstrap requires a DHT configuration")
            return
        if self.dht.first_seed == bool(self.bootstrap_peers):
            raise ValueError("only the first seed has an empty bootstrap list")
        if len(self.bootstrap_peers) > self.dht.ALPHA or len(
            {p.node_id for p in self.bootstrap_peers}
        ) != len(self.bootstrap_peers):
            raise ValueError("bootstrap peers must be distinct and limited to ALPHA")


def _merge_config(base: dict, overlay: dict) -> dict:
    merged = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_config(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_profile(path: Path) -> dict:
    """Load a small UTF-8 TOML profile with same-directory inheritance."""
    path = path.resolve()

    def read(current: Path, seen: frozenset[Path]) -> dict:
        if current in seen:
            raise ValueError("configuration profile inheritance cycle")
        with current.open("rb") as stream:
            data = tomllib.load(stream)
        profile = data.pop("profile", {})
        if not isinstance(profile, dict) or profile.keys() - {"extends"}:
            raise ValueError("invalid profile settings")
        parent_name = profile.get("extends")
        if parent_name is None:
            return data
        if type(parent_name) is not str or not parent_name:
            raise ValueError("invalid profile parent")
        parent = (current.parent / parent_name).resolve()
        if not parent.is_relative_to(path.parent):
            raise ValueError("profile parent must stay in the profile directory")
        return _merge_config(read(parent, seen | {current}), data)

    try:
        return read(path, frozenset())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("invalid configuration profile") from exc


def load_config(path: Path) -> NodeConfig:
    raw = load_profile(path)
    if (
        not {"node", "transport"}
        <= raw.keys()
        <= {"node", "transport", "dht", "security", "tunnel", "app"}
    ):
        raise ValueError("invalid configuration sections")
    node = raw["node"]
    if not isinstance(node, dict) or node.keys() - {
        "NODE_STATE_DIR",
        "LISTEN_HOST",
        "LISTEN_PORT",
        "LOG_LEVEL",
        "BOOTSTRAP_PEERS",
    }:
        raise ValueError("invalid node settings")
    try:
        if not isinstance(node["NODE_STATE_DIR"], str) or not node["NODE_STATE_DIR"]:
            raise ValueError("empty state directory")
        peers = node.get("BOOTSTRAP_PEERS", [])
        if not isinstance(peers, list):
            raise ValueError("expected a list of bootstrap peers")
        seeds = []
        for peer in peers:
            if not isinstance(peer, dict) or peer.keys() != {"host", "port", "node_id"}:
                raise ValueError("invalid bootstrap peer")
            seeds.append(
                Seed(peer["host"], peer["port"], bytes.fromhex(peer["node_id"]))
            )
        transport = dict(raw["transport"])
        impairment_raw = transport.pop("impairment", {})
        if not isinstance(impairment_raw, dict):
            raise ValueError("invalid transport impairment section")
        transport["impairment"] = ImpairmentConfig(**impairment_raw)
        return NodeConfig(
            state_dir=(path.parent / node["NODE_STATE_DIR"]).resolve(),
            port=node["LISTEN_PORT"],
            host=node.get("LISTEN_HOST", "127.0.0.1"),
            log_level=node.get("LOG_LEVEL", "INFO"),
            transport=TransportConfig(**transport),
            bootstrap_peers=tuple(seeds),
            dht=DhtConfig(**raw["dht"]) if "dht" in raw else None,
            security=SecurityConfig(**raw["security"]) if "security" in raw else None,
            tunnel=TunnelConfig(**raw.get("tunnel", {})),
            app=AppConfig(**raw.get("app", {})),
        )
    except (TypeError, KeyError) as exc:
        raise ValueError("invalid configuration fields") from exc
