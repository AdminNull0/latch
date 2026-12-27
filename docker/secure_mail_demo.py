"""Local Docker demonstration. Each agent receives only its own private keys."""
import json
import socket
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID

from latch.identity import Identity
from latch.secure_mail import (MailStore, SecureMailClient, SecureMailServer, descriptor,
                               open_envelope, server_tls, _box_key, _new_file)


def read(path):
    return json.loads(Path(path).read_text())


def bootstrap():
    peers = []
    for name in ("sender", "recipient"):
        identity, key = Identity.generate(), X25519PrivateKey.generate()
        identity.save(f"/{name}/identity.json")
        _new_file(f"/{name}/box.json", {"private_key": key.private_bytes_raw().hex()}, private=True)
        public = descriptor(identity, key)
        _new_file(f"/public/{name}.json", public)
        peers.append(public)
    sender, recipient = peers
    config = {
        sender["peer_id"]: {"descriptor": sender, "permissions": ["send"],
                            "recipients": [recipient["peer_id"]]},
        recipient["peer_id"]: {"descriptor": recipient, "permissions": ["receive"], "recipients": []},
    }
    _new_file("/public/peers.json", config)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mailbox")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("mailbox")]), critical=False)
            .sign(key, hashes.SHA256()))
    Path("/public/ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    from latch.privatefile import write_private_file
    write_private_file("/tls/key.pem", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode("ascii"))
    print("Created isolated agent identities and local TLS certificate", flush=True)


def main(role):
    if role == "bootstrap":
        bootstrap()
    elif role == "mailbox":
        with SecureMailServer(("0.0.0.0", 8443), MailStore("/database/mail.sqlite"),
                              read("/public/peers.json"), server_tls("/public/ca.pem", "/tls/key.pem")) as server:
            server.serve_forever()
    elif role == "health":
        ctx = ssl.create_default_context(cafile="/public/ca.pem")
        with socket.create_connection(("localhost", 8443), timeout=3) as sock:
            # The certificate names the service, including for the local health check.
            with ctx.wrap_socket(sock, server_hostname="mailbox"):
                pass
    else:
        identity = Identity.load(f"/{role}/identity.json")
        client = SecureMailClient("https://mailbox:8443", identity, ca_file="/public/ca.pem")
        if role == "sender":
            target = read("/public/recipient.json")
            seq = client.send(target, target["peer_id"], "Latch secure mailbox integration")
            print(f"Sent encrypted message, sequence {seq}", flush=True)
        elif role == "recipient":
            sender = read("/public/sender.json")
            messages = client.poll()
            assert len(messages) == 1
            item = messages[0]
            assert open_envelope(item["envelope"], sender, identity, _box_key("/recipient/box.json")) == \
                "Latch secure mailbox integration"
            client.ack(item["seq"])
            assert client.poll() == []
            print("Verified, decrypted and acknowledged message", flush=True)
        else:
            raise ValueError("unknown role")


if __name__ == "__main__":
    main(sys.argv[1])
