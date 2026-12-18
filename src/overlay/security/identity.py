"""Persistent Ed25519 identity used in the pilot's protocol contacts."""

from contextlib import contextmanager
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
import os
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


NODE_ID_BYTES = 32


def identity_key_path(state_dir: Path) -> Path:
    return state_dir / "identity" / "key.pem"


def write_identity_file(path: Path, payload: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def node_id_from_public_key(public_key: bytes) -> bytes:
    if type(public_key) is not bytes or len(public_key) != NODE_ID_BYTES:
        raise ValueError("expected a 32-byte raw Ed25519 public key")
    return sha256(public_key).digest()


def matches_node_id(node_id: bytes, public_key: bytes) -> bool:
    return (
        type(node_id) is bytes
        and len(node_id) == NODE_ID_BYTES
        and type(public_key) is bytes
        and len(public_key) == NODE_ID_BYTES
        and compare_digest(node_id, node_id_from_public_key(public_key))
    )


@contextmanager
def locked_state(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (path / ".lock").open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def load_identity(state_dir: Path) -> Ed25519PrivateKey:
    path = identity_key_path(state_dir)
    try:
        private_key = serialization.load_pem_private_key(
            path.read_bytes(), password=None
        )
    except FileNotFoundError:
        private_key = Ed25519PrivateKey.generate()
        write_identity_file(
            path,
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("state identity must use Ed25519")
    return private_key


def load_public_identity(state_dir: Path) -> tuple[bytes, bytes]:
    public_key = load_identity(state_dir).public_key().public_bytes_raw()
    return node_id_from_public_key(public_key), public_key
