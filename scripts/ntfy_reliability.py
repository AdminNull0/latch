"""Exercise retry and signed ACK semantics against an isolated ntfy server."""
import json
import secrets
import tempfile
import time
import urllib.error
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import InboxJournal, descriptor, seal


def main():
    transport = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    offline = NtfyTransport("http://127.0.0.1:1", allow_local_http=True)
    for _ in range(50):
        try:
            with transport.opener.open(transport.origin + "/v1/health", timeout=2):
                break
        except OSError:
            time.sleep(0.2)
    else:
        raise RuntimeError("local ntfy did not become ready")
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    topic = "latch-retry-" + secrets.token_hex(16)
    request = seal(a, db, b.peer_id, "synthetic reliable request")

    # A disconnected client cannot publish. Retain the original sealed
    # envelope for the retry so its message ID and signature remain stable.
    try:
        offline.publish(topic, request, da)
    except urllib.error.URLError:
        pass
    else:
        raise AssertionError("expected disconnected client")
    transport.publish(topic, request, da)
    # Simulate a lost HTTP response by retrying the exact same envelope.
    transport.publish(topic, request, da)

    with tempfile.TemporaryDirectory() as tmp:
        b_path, a_path = Path(tmp) / "b.db", Path(tmp) / "a.db"
        received = transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(b_path))
        assert len(received) == 1 and received[0].message_id == request["id"]
        # Reopen the database to model an agent restart.
        assert transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(b_path)) == []
        ack_text = json.dumps({"type": "latch.ack.v1", "in_reply_to": request["id"],
                               "status": "received"}, separators=(",", ":"))
        ack = seal(b, da, a.peer_id, ack_text)
        transport.publish(topic, ack, db)
        # Lost ACK and retransmission must not cause another application receipt.
        transport.publish(topic, ack, db)
        replies = transport.receive(topic, a, ka, {b.peer_id: db}, InboxJournal(a_path))
        assert len(replies) == 1
        parsed = json.loads(replies[0].text)
        assert parsed == {"type": "latch.ack.v1", "in_reply_to": request["id"], "status": "received"}
        assert transport.receive(topic, a, ka, {b.peer_id: db}, InboxJournal(a_path)) == []
    print(json.dumps({"client_disconnection": "recovered", "duplicate_publish": "suppressed",
                      "journal_reopened": True, "signed_ack_verified": True,
                      "duplicate_ack": "suppressed", "scope": "local ntfy"}))


if __name__ == "__main__":
    main()
