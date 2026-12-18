import asyncio
from contextlib import ExitStack
from dataclasses import replace
from secrets import randbelow
import socket

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab.runner import RunAuthority
from overlay.dht.routing import Contact
from overlay.node import Node
from overlay.security.certificates import Admission, admission_path, prepare_certificate
from overlay.security.identity import (
    load_identity,
    node_id_from_public_key,
    write_identity_file,
)
from overlay.security.tls import TLSCredentials


@pytest.fixture
def run_authority():
    return RunAuthority()


@pytest.fixture
def admitted_node(run_authority):
    def make(config):
        node = Node(replace(config, security=run_authority.config))
        certificate = node.enrollment_certificate()
        node.install_ticket(
            certificate, run_authority.ticket(certificate, node.contact["node_id"])
        )
        return node

    return make


@pytest.fixture
def tls_credentials(tmp_path, run_authority):
    def make(label: str) -> TLSCredentials:
        state = tmp_path / label
        key = load_identity(state)
        node_id = node_id_from_public_key(key.public_key().public_bytes_raw())
        certificate = prepare_certificate(state, key)
        security = run_authority.config
        admission = Admission(
            bytes.fromhex(security.run_id),
            node_id,
            certificate,
            run_authority.ticket(certificate, node_id),
        )
        write_identity_file(admission_path(state), admission.encode())
        return TLSCredentials.load(state, security, node_id)

    return make


class _MemoryStream:
    def __init__(self, fragment: int) -> None:
        self._incoming = asyncio.Queue()
        self._buffer = bytearray()
        self._fragment = fragment
        self._eof = False
        self.closed = False
        self.writes = []
        self.transform = bytes
        self.other: _MemoryStream

    async def read(self, size: int) -> bytes:
        if not self._buffer and not self._eof:
            data = await self._incoming.get()
            if data is None:
                self._eof = True
            else:
                self._buffer.extend(data)
        length = min(size, self._fragment)
        result = bytes(self._buffer[:length])
        del self._buffer[:length]
        return result

    def write(self, data: bytes) -> None:
        if self.closed:
            raise ConnectionAbortedError("test stream is closed")
        encoded = self.transform(data)
        self.writes.append(encoded)
        self.other._incoming.put_nowait(encoded)

    async def drain(self) -> None:
        await asyncio.sleep(0)

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.other._incoming.put_nowait(None)


@pytest.fixture
def memory_pair():
    def make(fragment: int = 37):
        left, right = _MemoryStream(fragment), _MemoryStream(fragment)
        left.other, right.other = right, left
        return left, right

    return make


@pytest.fixture
def tunnel_contacts():
    return tuple(
        Contact(node_id_from_public_key(public), public, "127.0.0.1", port)
        for port in range(9401, 9408)
        for public in (Ed25519PrivateKey.generate().public_key().public_bytes_raw(),)
    )


@pytest.fixture
def free_listener_range():
    def choose(count: int) -> int:
        # A future listener must not compete with outbound ephemeral ports
        # allocated while earlier subprocesses are bootstrapping.
        for _ in range(30):
            first = 15_000 + randbelow(15_000 - count)
            with ExitStack() as stack:
                try:
                    for port in range(first, first + count):
                        sock = stack.enter_context(socket.socket())
                        sock.bind(("127.0.0.1", port))
                except OSError:
                    continue
                return first
        pytest.fail("no free listener range for subprocess integration")

    return choose
