"""Exercise the durable outbox against an isolated ntfy server."""
import json
import pathlib
import secrets
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_outbox import NtfyOutbox, NtfyReceiptStore
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import InboxJournal, descriptor, seal


def main():
    transport = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    for _ in range(50):
        try:
            with transport.opener.open(transport.origin + "/v1/health", timeout=2):
                break
        except OSError:
            time.sleep(0.2)
    else:
        raise RuntimeError("ntfy unavailable")
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    topic = "latch-outbox-" + secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / "outbox.db"
        out = NtfyOutbox(path, a.peer_id, retry_seconds=1)
        request = seal(a, db, b.peer_id, "durable synthetic request")
        mid = out.enqueue(transport, topic, request, da)
        assert out.dispatch_due(transport, da)[0]["outcome"] == "published"
        assert out.status(mid)["state"] == "pending"
        # Restart the sender before it receives an ACK, then retry.
        time.sleep(1.1)
        out = NtfyOutbox(path, a.peer_id, retry_seconds=1)
        assert out.dispatch_due(transport, da)[0]["outcome"] == "published"
        journal = InboxJournal(root / "b.db")
        received = transport.receive(topic, b, kb, {a.peer_id: da}, journal)
        assert len(received) == 1 and received[0].message_id == mid
        requests = transport.read_envelopes(topic, b.peer_id, {a.peer_id: da})
        receipts = NtfyReceiptStore(root / "receipts.db", b.peer_id)
        assert receipts.ack_for(requests[0], da) is None
        ack = receipts.record_processed(requests[0], da, b, kb)
        transport.publish(topic, ack, db)
        # Simulate a lost ACK and a receiver restart before replaying it.
        receipts = NtfyReceiptStore(root / "receipts.db", b.peer_id)
        replay = receipts.ack_for(requests[-1], da)
        assert replay == ack
        transport.publish(topic, replay, db)
        acks = transport.read_envelopes(topic, a.peer_id, {b.peer_id: db})
        assert len(acks) == 2
        assert out.acknowledge(acks[0], db, a, ka)
        assert not out.acknowledge(acks[1], db, a, ka)
        assert NtfyOutbox(path, a.peer_id).status(mid)["state"] == "acked"
        assert out.dispatch_due(transport, da) == []
    print(json.dumps({"persistent_outbox": True, "retry_after_restart": True,
                      "recipient_dedup": True, "ack_replayed_after_restart": True,
                      "signed_ack": True, "duplicate_ack": "ignored"}))


if __name__ == "__main__":
    main()
