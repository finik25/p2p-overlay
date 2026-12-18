"""Mutual TLS 1.3 over an arbitrary ordered ByteStream."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from hmac import compare_digest
from pathlib import Path
import ssl
from typing import TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..config import SecurityConfig
from ..protocol.frame import HEADER_SIZE, MAX_FRAME_PAYLOAD
from ..transport.stream import ByteStream
from .certificates import (
    ADMISSION_MAX_BYTES,
    Admission,
    AdmissionError,
    admission_path,
    certificate_path,
    verified_certificate_id,
)
from .identity import identity_key_path


_BLOCK = 16_384
_MAX_BUFFER = HEADER_SIZE + MAX_FRAME_PAYLOAD
T = TypeVar("T")


class HandshakeError(OSError):
    """The stream never became available to the caller."""


@dataclass(frozen=True, slots=True)
class TLSCredentials:
    admission: Admission
    authority: Ed25519PublicKey
    certificate_path: Path
    key_path: Path

    @classmethod
    def load(
        cls, state_dir: Path, security: SecurityConfig, local_id: bytes
    ) -> "TLSCredentials":
        with admission_path(state_dir).open("rb") as stream:
            admission = Admission.decode(stream.read(ADMISSION_MAX_BYTES + 1))
        authority = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(security.authority_public_key)
        )
        admission.verify(
            authority, bytes.fromhex(security.run_id), expected_peer=local_id
        )
        certificate = certificate_path(state_dir)
        try:
            local_der = ssl.PEM_cert_to_DER_cert(
                certificate.read_text(encoding="ascii")
            )
        except (ValueError, UnicodeError) as exc:
            raise AdmissionError("certificate_invalid") from exc
        if not compare_digest(local_der, admission.cert_der):
            raise AdmissionError("certificate_pin")
        return cls(admission, authority, certificate, identity_key_path(state_dir))


def _context(
    credentials: TLSCredentials, peer: Admission, *, server_side: bool
) -> ssl.SSLContext:
    # Construct an empty context so platform CAs and SSLKEYLOGFILE are never loaded.
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
    )
    context.check_hostname = False
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.options |= ssl.OP_NO_TICKET
    context.post_handshake_auth = False
    if server_side:
        context.num_tickets = 0
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(peer.cert_der))
    context.load_cert_chain(
        str(credentials.certificate_path), str(credentials.key_path)
    )
    # CPython has no early-data mode. OpenSSL's default server allowance is zero.
    return context


async def _read_exactly(stream: ByteStream, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = await stream.read(size - len(data))
        if not chunk:
            raise AdmissionError("truncated_admission")
        data.extend(chunk)
    return bytes(data)


async def _send_admission(stream: ByteStream, admission: Admission) -> None:
    body = admission.encode()
    stream.write(len(body).to_bytes(2, "big") + body)
    await stream.drain()


async def _receive_admission(stream: ByteStream) -> Admission:
    size = int.from_bytes(await _read_exactly(stream, 2), "big")
    if not 1 <= size <= ADMISSION_MAX_BYTES:
        raise AdmissionError("admission_size")
    return Admission.decode(await _read_exactly(stream, size))


@dataclass(frozen=True, slots=True)
class TLSPeer:
    node_id: bytes
    version: str
    cipher: str


class TLSStream:
    """A bounded ByteStream with one reader and ordered writes."""

    def __init__(
        self, stream: ByteStream, context: ssl.SSLContext, *, server_side: bool
    ) -> None:
        self._stream = stream
        self._input = ssl.MemoryBIO()
        self._output = ssl.MemoryBIO()
        self._ssl = context.wrap_bio(self._input, self._output, server_side=server_side)
        self._encrypted_read = asyncio.Lock()
        self._encrypted_write = asyncio.Lock()
        self._plaintext_write = asyncio.Lock()
        self._input_generation = 0
        self._input_eof = False
        self._pending = bytearray()
        self._closed = False
        self._close_done = asyncio.Event()
        self._failed = False
        self._peer: TLSPeer | None = None

    @property
    def peer(self) -> TLSPeer:
        if self._peer is None:
            raise HandshakeError("handshake_required")
        return self._peer

    async def _authenticate(self, admission: Admission) -> None:
        await self._drive(self._ssl.do_handshake, flush=True)
        leaf = self._ssl.getpeercert(binary_form=True)
        cipher = self._ssl.cipher()
        if (
            self._ssl.version() != "TLSv1.3"
            or self._ssl.session_reused
            or cipher is None
        ):
            raise HandshakeError("tls_parameters")
        if leaf is None or not compare_digest(leaf, admission.cert_der):
            raise HandshakeError("certificate_pin")
        node_id = verified_certificate_id(leaf)
        if node_id != admission.node_id:
            raise HandshakeError("certificate_identity")
        self._peer = TLSPeer(node_id, "TLSv1.3", cipher[0])

    async def _receive_ciphertext(self, generation: int) -> None:
        async with self._encrypted_read:
            if self._input is None:
                raise ConnectionAbortedError("TLS stream closed")
            if generation != self._input_generation:
                return
            if self._input_eof:
                raise ssl.SSLEOFError("TLS stream ended")
            try:
                data = await self._stream.read(_BLOCK)
            except OSError:
                self._failed = True
                raise
            if self._input is None:
                raise ConnectionAbortedError("TLS stream closed")
            if data:
                self._input.write(data)
            else:
                self._input.write_eof()
                self._input_eof = True
            self._input_generation += 1

    async def _flush(self) -> None:
        async with self._encrypted_write:
            while self._output is not None and self._output.pending:
                try:
                    self._stream.write(self._output.read(_BLOCK))
                    await self._stream.drain()
                except (OSError, BufferError, asyncio.CancelledError):
                    self._failed = True
                    raise

    async def _drive(
        self, operation: Callable[[], T], *, flush: bool = False, closing: bool = False
    ) -> T:
        while (closing or not self._closed) and not self._failed:
            generation = self._input_generation
            pending_before = self._output.pending
            try:
                result = operation()
            except ssl.SSLWantReadError:
                if self._output.pending > pending_before:
                    await self._flush()
                await self._receive_ciphertext(generation)
            except ssl.SSLWantWriteError:
                if not self._output.pending:
                    raise ssl.SSLError("TLS write made no progress") from None
                await self._flush()
            except ssl.SSLZeroReturnError:
                raise
            except ssl.SSLError:
                self._failed = True
                raise
            else:
                if flush or self._output.pending > pending_before:
                    await self._flush()
                if self._closed and not closing:
                    raise ConnectionAbortedError("TLS stream closed")
                return result
        raise ConnectionAbortedError("TLS stream closed")

    async def read(self, size: int) -> bytes:
        if self._peer is None:
            raise HandshakeError("handshake_required")
        try:
            return await self._drive(lambda: self._ssl.read(min(size, _BLOCK)))
        except ssl.SSLZeroReturnError:
            return b""

    def write(self, data: bytes) -> None:
        if self._peer is None:
            raise HandshakeError("handshake_required")
        if self._closed or self._failed:
            raise ConnectionAbortedError("TLS stream closed")
        if len(self._pending) + len(data) > _MAX_BUFFER:
            raise BufferError("TLS plaintext queue limit")
        self._pending.extend(data)

    async def drain(self) -> None:
        async with self._plaintext_write:
            if self._closed or self._failed:
                raise ConnectionAbortedError("TLS stream closed")
            try:
                while self._pending:
                    chunk = bytes(self._pending[:_BLOCK])
                    written = await self._drive(
                        lambda: self._ssl.write(chunk), flush=True
                    )
                    del self._pending[:written]
            except (asyncio.CancelledError, OSError, BufferError):
                # SSL_write may have consumed plaintext before drain was interrupted.
                self._failed = True
                self._pending.clear()
                await self.close()
                raise

    async def close(self) -> None:
        if self._closed:
            await self._close_done.wait()
            return
        self._closed = True
        self._pending.clear()
        try:
            if self._peer is not None and not self._failed:
                async with asyncio.timeout(0.25):
                    await self._drive(self._ssl.unwrap, flush=True, closing=True)
        except (OSError, TimeoutError):
            pass
        finally:
            try:
                await self._stream.close()
            finally:
                # MemoryBIO has no close method. Release native references even if
                # a caller retains a closed stream for its peer metadata.
                self._ssl = self._input = self._output = None
                self._close_done.set()


async def open_secure_stream(
    stream: ByteStream,
    credentials: TLSCredentials,
    *,
    server_side: bool,
    expected_peer: bytes | None,
    timeout_s: float,
    stream_factory: Callable[[ByteStream, Admission], ByteStream] | None = None,
) -> TLSStream:
    """Authenticate and pin the remote leaf before handing over the stream.

    The caller owns the underlying stream until this function succeeds.
    An inbound hop takes its expected identity from the signed admission.
    An outbound hop and either E2E role with a known peer supply the pin.
    """
    if not server_side and expected_peer is None:
        raise HandshakeError("admission_pin_required")
    try:
        async with asyncio.timeout(timeout_s):
            if not server_side:
                await _send_admission(stream, credentials.admission)
            peer = await _receive_admission(stream)
            peer.verify(
                credentials.authority,
                credentials.admission.run_id,
                expected_peer=expected_peer,
            )
            if server_side:
                await _send_admission(stream, credentials.admission)
            encrypted_stream = (
                stream_factory(stream, peer) if stream_factory is not None else stream
            )
            tls = TLSStream(
                encrypted_stream,
                _context(credentials, peer, server_side=server_side),
                server_side=server_side,
            )
            await tls._authenticate(peer)
            return tls
    except HandshakeError:
        raise
    except AdmissionError as exc:
        raise HandshakeError(str(exc)) from exc
    except TimeoutError as exc:
        raise HandshakeError("handshake_timeout") from exc
    except ssl.SSLCertVerificationError as exc:
        raise HandshakeError("tls_peer_certificate") from exc
    except ssl.SSLError as exc:
        raise HandshakeError("tls_handshake") from exc
    except OSError as exc:
        raise HandshakeError("handshake_io") from exc


async def open_end_to_end_stream(
    stream: ByteStream,
    credentials: TLSCredentials,
    *,
    server_side: bool,
    expected_peer: bytes,
    timeout_s: float,
) -> TLSStream:
    if type(expected_peer) is not bytes or len(expected_peer) != 32:
        raise HandshakeError("admission_pin_required")
    return await open_secure_stream(
        stream,
        credentials,
        server_side=server_side,
        expected_peer=expected_peer,
        timeout_s=timeout_s,
    )
