"""Ed25519 leaf certificates and signed offline admission for one lab run."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

from ..protocol.codec import decode_payload, encode_payload
from ..protocol.frame import ProtocolError
from .identity import node_id_from_public_key, write_identity_file


ADMISSION_MAX_BYTES = 4096
ADMISSION_DOMAIN = b"overlay-admit-v1\x00"
_LEAF_CONSTRAINTS = x509.BasicConstraints(ca=False, path_length=None)
_LEAF_USAGE = x509.KeyUsage(
    digital_signature=True,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=False,
    crl_sign=False,
    encipher_only=False,
    decipher_only=False,
)
_TLS_ROLES = (ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH)


class AdmissionError(ValueError):
    """Stable rejection reason safe for a diagnostic log."""


def certificate_path(state_dir: Path) -> Path:
    return state_dir / "identity" / "cert.pem"


def admission_path(state_dir: Path) -> Path:
    return state_dir / "identity" / "admission.cbor"


def create_certificate(
    identity: Ed25519PrivateKey, *, now: datetime | None = None
) -> x509.Certificate:
    start = now if now is not None else datetime.now(timezone.utc)
    public = identity.public_key()
    node_id = node_id_from_public_key(public.public_bytes_raw())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_id.hex())])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=30))
        .add_extension(_LEAF_CONSTRAINTS, critical=True)
        .add_extension(_LEAF_USAGE, critical=True)
        .add_extension(x509.ExtendedKeyUsage(_TLS_ROLES), critical=False)
        .sign(identity, algorithm=None)
    )


def _read_leaf(der: bytes) -> tuple[x509.Certificate, bytes]:
    try:
        leaf = x509.load_der_x509_certificate(der)
        public = leaf.public_key()
        roles = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if (
            leaf.public_bytes(Encoding.DER) != der
            or leaf.version is not x509.Version.v3
            or leaf.signature_algorithm_oid != SignatureAlgorithmOID.ED25519
            or not isinstance(public, Ed25519PublicKey)
            or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
            != _LEAF_CONSTRAINTS
            or leaf.extensions.get_extension_for_class(x509.KeyUsage).value
            != _LEAF_USAGE
            or len(roles) != len(_TLS_ROLES)
            or set(roles) != set(_TLS_ROLES)
        ):
            raise AdmissionError("certificate_profile")
        leaf.verify_directly_issued_by(leaf)
    except AdmissionError:
        raise
    except (
        ValueError,
        TypeError,
        InvalidSignature,
        UnsupportedAlgorithm,
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        x509.InvalidVersion,
    ) as exc:
        raise AdmissionError("certificate_invalid") from exc
    return leaf, node_id_from_public_key(public.public_bytes_raw())


def _check_validity(leaf: x509.Certificate, now: datetime | None) -> None:
    when = now if now is not None else datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= when < leaf.not_valid_after_utc:
        raise AdmissionError("certificate_time")


def verified_certificate_id(der: bytes, *, now: datetime | None = None) -> bytes:
    leaf, node_id = _read_leaf(der)
    _check_validity(leaf, now)
    return node_id


def prepare_certificate(state_dir: Path, identity: Ed25519PrivateKey) -> bytes:
    """Return the public DER. Renewal keeps the private key and requires a new ticket."""
    path = certificate_path(state_dir)
    now = datetime.now(timezone.utc)
    try:
        stored = path.read_bytes()
    except FileNotFoundError:
        stored = None
    if stored is not None:
        try:
            der = x509.load_pem_x509_certificate(stored).public_bytes(Encoding.DER)
        except ValueError as exc:
            raise AdmissionError("certificate_invalid") from exc
        leaf, node_id = _read_leaf(der)
        if node_id != node_id_from_public_key(identity.public_key().public_bytes_raw()):
            raise AdmissionError("certificate_identity")
        if now < leaf.not_valid_after_utc:
            _check_validity(leaf, now)
            return der
    leaf = create_certificate(identity, now=now)
    write_identity_file(path, leaf.public_bytes(Encoding.PEM))
    return leaf.public_bytes(Encoding.DER)


def admission_signing_bytes(run_id: bytes, node_id: bytes, cert_der: bytes) -> bytes:
    return ADMISSION_DOMAIN + run_id + node_id + sha256(cert_der).digest()


@dataclass(frozen=True, slots=True)
class Admission:
    run_id: bytes
    node_id: bytes
    cert_der: bytes
    ticket: bytes = field(repr=False)

    def __post_init__(self) -> None:
        for value, size in ((self.run_id, 16), (self.node_id, 32), (self.ticket, 64)):
            if type(value) is not bytes or len(value) != size:
                raise AdmissionError("admission_format")
        if (
            type(self.cert_der) is not bytes
            or not 1 <= len(self.cert_der) <= ADMISSION_MAX_BYTES
        ):
            raise AdmissionError("admission_size")

    def encode(self) -> bytes:
        body = encode_payload(
            {
                "run_id": self.run_id,
                "node_id": self.node_id,
                "cert_der": self.cert_der,
                "ticket": self.ticket,
            }
        )
        if not 1 <= len(body) <= ADMISSION_MAX_BYTES:
            raise AdmissionError("admission_size")
        return body

    @classmethod
    def decode(cls, body: bytes) -> "Admission":
        if not 1 <= len(body) <= ADMISSION_MAX_BYTES:
            raise AdmissionError("admission_size")
        try:
            value = decode_payload(body)
            if value.keys() != {"run_id", "node_id", "cert_der", "ticket"}:
                raise AdmissionError("admission_format")
            return cls(**value)
        except ProtocolError:
            raise AdmissionError("admission_format") from None

    def verify(
        self,
        authority: Ed25519PublicKey,
        run_id: bytes,
        *,
        expected_peer: bytes | None = None,
        now: datetime | None = None,
    ) -> None:
        if self.run_id != run_id:
            raise AdmissionError("admission_run")
        try:
            authority.verify(
                self.ticket,
                admission_signing_bytes(self.run_id, self.node_id, self.cert_der),
            )
        except InvalidSignature as exc:
            raise AdmissionError("admission_ticket") from exc
        if verified_certificate_id(self.cert_der, now=now) != self.node_id:
            raise AdmissionError("certificate_identity")
        if expected_peer is not None and self.node_id != expected_peer:
            raise AdmissionError("admission_pin")


def issue_admission(
    authority: Ed25519PrivateKey,
    run_id: bytes,
    cert_der: bytes,
    *,
    expected_peer: bytes,
    now: datetime | None = None,
) -> Admission:
    if type(cert_der) is not bytes or not 1 <= len(cert_der) <= ADMISSION_MAX_BYTES:
        raise AdmissionError("admission_size")
    node_id = verified_certificate_id(cert_der, now=now)
    if node_id != expected_peer:
        raise AdmissionError("certificate_identity")
    ticket = authority.sign(admission_signing_bytes(run_id, node_id, cert_der))
    return Admission(run_id, node_id, cert_der, ticket)
