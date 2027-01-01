"""TLS 1.3 helpers with peer_id channel binding (S-01).

Certificate CN is the Ed25519 peer_id. Encrypted invites carry the server
certificate PEM so the client can pin it (CERT_REQUIRED) and then confirm
CN == invite.peer_id. CERT_NONE is not the normal path.
"""

from __future__ import annotations

import os
import ssl
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .errors import Err
from .identity import Identity, InviteError

# Explicit lab escape hatch. Off unless the caller sets the flag or this env var to "1".
TLS_INSECURE_LAB_ENV = "LATCH_TLS_INSECURE_LAB"


@dataclass
class TlsMaterial:
    cert_pem: bytes
    key_pem: bytes
    cert_path: Path
    key_path: Path
    _dir: tempfile.TemporaryDirectory[str]

    def close(self) -> None:
        self._dir.cleanup()

    def cert_pem_text(self) -> str:
        return self.cert_pem.decode("ascii")


def tls_insecure_lab_enabled(flag: bool = False) -> bool:
    """Reject legacy certificate-verification bypasses."""
    if flag or os.environ.get(TLS_INSECURE_LAB_ENV, "").strip() == "1":
        raise InviteError("insecure_tls_disabled")
    return False


def build_tls_material(identity: Identity, *, days: int = 30) -> TlsMaterial:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, identity.peer_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Latch"),
        ]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    tmp = tempfile.TemporaryDirectory(prefix="latch-tls-")
    base = Path(tmp.name)
    cert_path = base / "cert.pem"
    key_path = base / "key.pem"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    return TlsMaterial(cert_pem=cert_pem, key_pem=key_pem, cert_path=cert_path, key_path=key_path, _dir=tmp)


def server_ssl_context(material: TlsMaterial) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(material.cert_path), keyfile=str(material.key_path))
    return ctx


def peer_id_from_cert_pem(cert_pem: str | bytes) -> str | None:
    raw = cert_pem.encode("ascii") if isinstance(cert_pem, str) else cert_pem
    parsed = x509.load_pem_x509_certificate(raw)
    for attr in parsed.subject:
        if attr.oid == NameOID.COMMON_NAME:
            return str(attr.value)
    return None


def client_ssl_context(
    *,
    pinned_cert_pem: str | bytes | None = None,
    insecure_lab: bool = False,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Latch identity is peer_id, not DNS. Hostname checks stay off; pin + CN bind.
    ctx.check_hostname = False
    tls_insecure_lab_enabled(insecure_lab)
    if not pinned_cert_pem:
        raise InviteError(Err.TLS_CERT_REQUIRED)
    pem = pinned_cert_pem.decode("ascii") if isinstance(pinned_cert_pem, bytes) else pinned_cert_pem
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=pem)
    return ctx


def peer_id_from_ssl_socket(ssock: ssl.SSLSocket) -> str | None:
    der = ssock.getpeercert(binary_form=True)
    if not der:
        return None
    parsed = x509.load_der_x509_certificate(der)
    for attr in parsed.subject:
        if attr.oid == NameOID.COMMON_NAME:
            return str(attr.value)
    return None


def assert_peer_certificate(ssock: ssl.SSLSocket, *, expected_peer_id: str, pinned_cert_pem: str | None) -> None:
    """Fail closed unless the presented cert matches the invite identity (and pin)."""
    bound = peer_id_from_ssl_socket(ssock)
    if bound != expected_peer_id:
        raise InviteError(Err.PEER_MISMATCH)
    if pinned_cert_pem:
        presented = ssock.getpeercert(binary_form=True)
        expected = x509.load_pem_x509_certificate(
            pinned_cert_pem.encode("ascii") if isinstance(pinned_cert_pem, str) else pinned_cert_pem
        ).public_bytes(serialization.Encoding.DER)
        if not presented or presented != expected:
            raise InviteError(Err.PEER_MISMATCH)
