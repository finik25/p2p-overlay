import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import ssl
import traceback

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID
import pytest

from overlay.config import SecurityConfig
from overlay.protocol.codec import encode_payload
from overlay.security.certificates import (
    Admission,
    AdmissionError,
    admission_signing_bytes,
    create_certificate,
    issue_admission,
    prepare_certificate,
    verified_certificate_id,
)
from overlay.security.identity import (
    load_identity,
    node_id_from_public_key,
    write_identity_file,
)
from overlay.security.tls import TLSCredentials, _context, open_secure_stream
from overlay.tunnel.stream import FragmentQueue, TunnelStream


def test_ed25519_certificate_profile_and_public_identity():
    identity = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    certificate = create_certificate(identity, now=now)
    der = certificate.public_bytes(Encoding.DER)
    key = identity.public_key().public_bytes_raw()
    assert certificate.issuer == certificate.subject
    assert certificate.version is x509.Version.v3
    assert certificate.signature_algorithm_oid == SignatureAlgorithmOID.ED25519
    assert certificate.not_valid_before_utc == now
    assert certificate.not_valid_after_utc == now + timedelta(days=30)
    assert not certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca
    usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and not usage.key_cert_sign
    assert set(
        certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ) == {
        ExtendedKeyUsageOID.CLIENT_AUTH,
        ExtendedKeyUsageOID.SERVER_AUTH,
    }
    assert (
        verified_certificate_id(der, now=now)
        == node_id_from_public_key(key)
        == sha256(key).digest()
    )
    certificate.verify_directly_issued_by(certificate)
    with pytest.raises(AdmissionError, match="certificate_time"):
        verified_certificate_id(der, now=certificate.not_valid_after_utc)


def test_admission_signature_binds_run_identity_and_exact_der(tls_credentials):
    admission = tls_credentials("member").admission
    authority = Ed25519PrivateKey.generate()
    signed = issue_admission(
        authority, admission.run_id, admission.cert_der, expected_peer=admission.node_id
    )
    transcript = admission_signing_bytes(signed.run_id, signed.node_id, signed.cert_der)
    assert transcript == (
        b"overlay-admit-v1\x00"
        + signed.run_id
        + signed.node_id
        + sha256(signed.cert_der).digest()
    )
    authority.public_key().verify(signed.ticket, transcript)
    canonical = signed.encode()
    assert Admission.decode(canonical) == signed
    signed.verify(authority.public_key(), signed.run_id, expected_peer=signed.node_id)
    for altered in (
        replace(signed, node_id=bytes(32)),
        replace(signed, cert_der=signed.cert_der + b"\x00"),
        replace(signed, run_id=bytes(16)),
    ):
        with pytest.raises(AdmissionError, match="admission_ticket"):
            altered.verify(authority.public_key(), altered.run_id)
    with pytest.raises(AdmissionError, match="admission_format"):
        Admission.decode(canonical + b"\x00")


def test_admission_diagnostics_omit_peer_supplied_fields_and_ticket(tls_credentials):
    creds = tls_credentials("member")
    marker = "unit_diagnostic_marker"
    with pytest.raises(AdmissionError) as rejected:
        Admission.decode(encode_payload({marker: 1}))
    assert marker not in "".join(traceback.format_exception(rejected.value))
    assert repr(creds.admission.ticket) not in repr(creds)


@pytest.mark.parametrize("role", [False, True], ids=["client", "server"])
def test_tls_context_pins_one_leaf_and_disables_resumption(
    tls_credentials, tmp_path, monkeypatch, role
):
    local, remote = tls_credentials("local"), tls_credentials("remote")
    keylog = tmp_path / "keylog-must-stay-absent"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
    context = _context(local, remote.admission, server_side=role)
    assert context.minimum_version == context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED and not context.check_hostname
    assert context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN
    assert context.options & ssl.OP_NO_TICKET
    assert context.cert_store_stats() == {"x509": 1, "x509_ca": 0, "crl": 0}
    assert not context.post_handshake_auth and context.keylog_filename is None
    if role:
        assert context.num_tickets == 0
    assert not keylog.exists()


def test_security_configuration_loads_public_data_only(tls_credentials):
    creds = tls_credentials("local")
    with pytest.raises(ValueError):
        SecurityConfig(creds.admission.run_id.hex(), "not a public key")
    assert verified_certificate_id(creds.admission.cert_der) == creds.admission.node_id
    assert len(creds.admission.ticket) == 64


def test_local_ticket_cannot_be_loaded_for_another_run(tls_credentials, run_authority):
    member = tls_credentials("member")
    wrong = replace(run_authority.config, run_id=bytes(16).hex())
    with pytest.raises(AdmissionError, match="admission_run"):
        TLSCredentials.load(member.key_path.parents[1], wrong, member.admission.node_id)


def test_certificate_renewal_keeps_identity_and_requires_new_ticket(
    tls_credentials, run_authority
):
    member = tls_credentials("member")
    state = member.key_path.parents[1]
    key = load_identity(state)
    then = datetime.now(timezone.utc) - timedelta(days=31)
    write_identity_file(
        member.certificate_path,
        create_certificate(key, now=then).public_bytes(Encoding.PEM),
    )
    new_certificate = prepare_certificate(state, key)
    assert new_certificate != member.admission.cert_der
    assert verified_certificate_id(new_certificate) == member.admission.node_id
    with pytest.raises(AdmissionError, match="certificate_pin"):
        TLSCredentials.load(state, run_authority.config, member.admission.node_id)


def test_memorybio_adapter_handles_fragmented_full_duplex_stream(
    tls_credentials, memory_pair
):
    async def verify():
        client, server = tls_credentials("client"), tls_credentials("server")
        left, right = memory_pair(fragment=113)
        a, b = await asyncio.gather(
            open_secure_stream(
                left,
                client,
                server_side=False,
                expected_peer=server.admission.node_id,
                timeout_s=2,
            ),
            open_secure_stream(
                right,
                server,
                server_side=True,
                expected_peer=client.admission.node_id,
                timeout_s=2,
            ),
        )

        async def send(stream, data):
            stream.write(data)
            await stream.drain()

        async def receive(stream, length):
            chunks = bytearray()
            while len(chunks) < length:
                chunk = await stream.read(min(length - len(chunks), 257))
                assert chunk
                chunks.extend(chunk)
            return bytes(chunks)

        to_server, to_client = b"a" * 65_560, b"b" * 29_171
        try:
            assert (
                a.peer.node_id == server.admission.node_id
                and b.peer.node_id == client.admission.node_id
            )
            assert a.peer.version == b.peer.version == "TLSv1.3"
            async with asyncio.timeout(4):
                _, _, at_server, at_client = await asyncio.gather(
                    send(a, to_server),
                    send(b, to_client),
                    receive(b, len(to_server)),
                    receive(a, len(to_client)),
                )
                assert (at_server, at_client) == (to_server, to_client)
                assert a._ssl.session is not None and not a._ssl.session.has_ticket
                await a.close()
                assert await b.read(1) == b""
        finally:
            await asyncio.gather(a.close(), b.close())

    asyncio.run(verify())


def test_inner_tls_progresses_after_both_tunnel_queues_fill(tls_credentials):
    async def verify():
        credentials = [tls_credentials(name) for name in ("left", "right")]
        queues = [FragmentQueue(), FragmentQueue()]
        full = [asyncio.Event(), asyncio.Event()]

        def endpoint(index):
            async def send(offset, data):
                remote = queues[1 - index]
                if remote._queue.full():
                    full[index].set()
                await remote.put(offset, data)

            return TunnelStream(queues[index], send, queues[index].close)

        async def receive(stream, count):
            body = bytearray()
            while len(body) < count:
                part = await stream.read(count - len(body))
                assert part
                body.extend(part)
            return bytes(body)

        async with asyncio.timeout(5):
            streams = await asyncio.gather(
                *(
                    open_secure_stream(
                        endpoint(i),
                        credentials[i],
                        server_side=bool(i),
                        expected_peer=credentials[1 - i].admission.node_id,
                        timeout_s=2,
                    )
                    for i in range(2)
                )
            )
            samples = [b"a" * 65000, b"b" * 65000]
            for stream, sample in zip(streams, samples, strict=True):
                stream.write(sample)
            writes = [asyncio.create_task(stream.drain()) for stream in streams]
            try:
                await asyncio.gather(*(event.wait() for event in full))
                assert not any(task.done() for task in writes)
                bodies = await asyncio.gather(
                    *(receive(stream, 65000) for stream in streams)
                )
                await asyncio.gather(*writes)
                assert bodies == samples[::-1]
            finally:
                await asyncio.gather(*(stream.close() for stream in streams))

    asyncio.run(verify())
