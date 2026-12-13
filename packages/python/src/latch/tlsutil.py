"""TLS 1.3 helpers with peer_id channel binding (S-01 interim).

Certificate CN is the Ed25519 peer_id. After TLS handshake the client checks
CN == invite.peer_id. This is real TLS 1.3, not cleartext.
"""

from __future__ import annotations

import ssl
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .identity import Identity


@dataclass
class TlsMaterial:
    cert_pem: bytes
    key_pem: bytes
    cert_path: Path
    key_path: Path
    _dir: tempfile.TemporaryDirectory[str]

    def close(self) -> None:
        self._dir.cleanup()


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


def client_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Trust comes from invite + CN == peer_id after handshake.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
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
