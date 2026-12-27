"""Real TLS and HPKE integration tests. No network outside the container."""
import json
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.secure_mail import (InboxJournal, MailStore, SecureMailClient, SecureMailServer, canonical,
                               descriptor, open_envelope, seal, server_tls, signed_headers,
                               verify_descriptor, verify_envelope)
from latch.tlsutil import build_tls_material


@pytest.fixture
def mailbox(tmp_path):
    a, b, c = (Identity.generate() for _ in range(3))
    ka, kb, kc = (X25519PrivateKey.generate() for _ in range(3))
    da, db, dc = descriptor(a, ka), descriptor(b, kb), descriptor(c, kc)
    peers = {
        a.peer_id: {"descriptor": da, "permissions": ["send"], "recipients": [b.peer_id]},
        b.peer_id: {"descriptor": db, "permissions": ["receive"], "recipients": []},
        c.peer_id: {"descriptor": dc, "permissions": ["receive"], "recipients": []},
    }
    material = build_tls_material(Identity.generate())
    path = tmp_path / "mail.sqlite"
    server = SecureMailServer(("127.0.0.1", 0), MailStore(path), peers,
                              server_tls(str(material.cert_path), str(material.key_path)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = "https://localhost:" + str(server.server_port)
    clients = [SecureMailClient(origin, x, ca_file=str(material.cert_path)) for x in (a, b, c)]
    try:
        yield a, b, c, ka, kb, kc, da, db, dc, clients, path, origin
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        material.close()


def test_encrypted_delivery_and_object_authorization(mailbox):
    a, b, c, _, kb, kc, da, db, dc, (send, receive, outsider), path, _ = mailbox
    message = "private handoff: café"
    envelope = seal(a, db, b.peer_id, message)
    seq = send.request("/v1/send", {"envelope": envelope})["seq"]
    assert send.request("/v1/send", {"envelope": envelope})["seq"] == seq
    assert outsider.poll() == []
    with pytest.raises(urllib.error.HTTPError):
        outsider.ack(seq)
    with pytest.raises(urllib.error.HTTPError):
        send.poll()
    with pytest.raises(urllib.error.HTTPError):
        send.send(dc, c.peer_id, "unauthorized destination")
    items = receive.poll()
    assert len(items) == 1 and items[0]["seq"] == seq
    assert open_envelope(items[0]["envelope"], da, b, kb) == message
    with pytest.raises(ValueError):
        open_envelope(items[0]["envelope"], da, c, kc)
    with sqlite3.connect(path) as dbconn:
        stored = dbconn.execute("SELECT envelope FROM messages").fetchone()[0]
    assert message not in stored and "ciphertext" in json.loads(stored)
    receive.ack(seq)
    assert receive.poll() == []
    assert send.request("/v1/send", {"envelope": envelope})["seq"] == seq
    assert receive.poll() == []


def test_tamper_expiry_and_pinned_keys(mailbox):
    a, b, c, _, kb, _, da, db, dc, (send, receive, _), _, _ = mailbox
    with pytest.raises(ValueError):
        verify_descriptor(db, c.peer_id)
    with pytest.raises(ValueError):
        verify_descriptor({**db, "encryption_key": dc["encryption_key"]}, b.peer_id)
    envelope = seal(a, db, b.peer_id, "original")
    tampered = {**envelope, "recipient": c.peer_id}
    with pytest.raises(ValueError):
        open_envelope(tampered, da, b, kb)
    with pytest.raises(urllib.error.HTTPError):
        send.request("/v1/send", {"envelope": tampered})
    with pytest.raises(ValueError):
        verify_envelope(envelope, da, now=envelope["expires"])
    assert receive.poll() == []


def test_https_auth_replay_and_tls_verification(mailbox):
    a, b, _, _, _, _, _, _, _, (send, receive, _), _, origin = mailbox
    body = canonical({"after": 0, "limit": 20})
    headers = signed_headers(b, "/v1/poll", body)
    def invoke(path, data=body):
        req = urllib.request.Request(origin + path, data=data, headers=headers, method="POST")
        return receive.opener.open(req, timeout=5)
    with invoke("/v1/poll") as response:
        assert response.status == 200
    with pytest.raises(urllib.error.HTTPError):
        invoke("/v1/poll")
    with pytest.raises(urllib.error.HTTPError):
        invoke("/v1/ack")
    with pytest.raises(urllib.error.HTTPError):
        invoke("/v1/poll", canonical({"after": 1, "limit": 20}))
    with pytest.raises(urllib.error.URLError):
        SecureMailClient(origin, a).poll()
    with pytest.raises(ValueError):
        SecureMailClient("http://localhost:8443", a)


def test_freshly_signed_expired_request(mailbox):
    _, b, _, _, _, _, _, _, _, (_, receive, _), _, origin = mailbox
    body = canonical({"after": 0, "limit": 1})
    headers = signed_headers(b, "/v1/poll", body, timestamp=int(time.time()) - 120)
    req = urllib.request.Request(origin + "/v1/poll", data=body, headers=headers, method="POST")
    with pytest.raises(urllib.error.HTTPError):
        receive.opener.open(req, timeout=5)


def test_persistent_recipient_deduplication(mailbox, tmp_path):
    a, b, _, _, kb, _, da, db, _, _, _, _ = mailbox
    envelope = seal(a, db, b.peer_id, "once")
    path = tmp_path / "inbox.sqlite"
    assert InboxJournal(path).accept(envelope, da, b, kb) == "once"
    assert InboxJournal(path).accept(envelope, da, b, kb) is None
    with pytest.raises(ValueError):
        InboxJournal(path).accept({**envelope, "signature": "00" * 64}, da, b, kb)
