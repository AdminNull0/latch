import json
import sqlite3
import time

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_outbox import NtfyOutbox, NtfyReceiptStore
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor, seal


def test_outbox_persistence_ack_and_authorization(tmp_path):
    a, b, other = (Identity.generate() for _ in range(3))
    ka, kb, ko = (X25519PrivateKey.generate() for _ in range(3))
    da, db, do = descriptor(a, ka), descriptor(b, kb), descriptor(other, ko)
    transport = NtfyTransport()
    path = tmp_path / "outbox.db"
    out = NtfyOutbox(path, a.peer_id)
    request = seal(a, db, b.peer_id, "private text")
    mid = out.enqueue(transport, "test", request, da)
    assert out.enqueue(transport, "test", request, da) == mid
    with pytest.raises(ValueError):
        out.enqueue(transport, "different", request, da)
    with pytest.raises(ValueError):
        NtfyOutbox(path, other.peer_id)
    with sqlite3.connect(path) as conn:
        assert "private text" not in conn.execute("SELECT envelope FROM outbox").fetchone()[0]
    ack_text = json.dumps({"type": "latch.ack.v1", "in_reply_to": mid, "status": "received"})
    bad = seal(other, da, a.peer_id, ack_text)
    with pytest.raises(ValueError):
        out.acknowledge(bad, do, a, ka)
    ack = seal(b, da, a.peer_id, ack_text)
    reopened = NtfyOutbox(path, a.peer_id)
    assert reopened.status(mid)["state"] == "pending"
    assert reopened.acknowledge(ack, db, a, ka)
    assert not reopened.acknowledge(ack, db, a, ka)
    assert reopened.status(mid)["state"] == "acked"
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT envelope FROM outbox").fetchone()[0] is None


def test_failed_connection_lease_recovery_and_attempt_limit(tmp_path):
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    offline = NtfyTransport("http://127.0.0.1:1", allow_local_http=True)
    path = tmp_path / "outbox.db"
    out = NtfyOutbox(path, a.peer_id, max_attempts=2, retry_seconds=1)
    mid = out.enqueue(offline, "test", seal(a, db, b.peer_id, "retry"), da)
    assert out.dispatch_due(offline, da)[0]["outcome"] == "retry"
    # Advance only the stored scheduling fields to model a crashed worker.
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE outbox SET next_at=0")
    assert out._claim(offline.origin) is not None
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE outbox SET lease_until=0")
    reopened = NtfyOutbox(path, a.peer_id, max_attempts=2, retry_seconds=1)
    assert reopened.dispatch_due(offline, da) == []
    assert reopened.status(mid)["state"] == "exhausted"
    assert reopened.resume(mid)
    assert reopened.status(mid)["attempts"] == 0


def test_receipt_replays_after_restart_and_rejects_conflicts(tmp_path):
    a, b, other = (Identity.generate() for _ in range(3))
    ka, kb, ko = (X25519PrivateKey.generate() for _ in range(3))
    da, db, do = descriptor(a, ka), descriptor(b, kb), descriptor(other, ko)
    request = seal(a, db, b.peer_id, "request")
    path = tmp_path / "receipts.db"
    receipts = NtfyReceiptStore(path, b.peer_id)
    assert receipts.ack_for(request, da) is None
    ack = receipts.record_processed(request, da, b, kb)
    reopened = NtfyReceiptStore(path, b.peer_id)
    assert reopened.ack_for(request, da) == ack
    assert reopened.record_processed(request, da, b, kb) == ack
    with pytest.raises(ValueError):
        NtfyReceiptStore(path, other.peer_id)
    with pytest.raises(ValueError):
        reopened.ack_for(seal(a, do, other.peer_id, "wrong recipient"), da)
    with pytest.raises(ValueError):
        reopened.ack_for(request, do)
    conflict = seal(a, db, b.peer_id, "different request", message_id=request["id"])
    with pytest.raises(ValueError, match="conflicting request ID"):
        reopened.ack_for(conflict, da)
    out = NtfyOutbox(tmp_path / "out.db", a.peer_id)
    out.enqueue(NtfyTransport(), "test", request, da)
    assert out.acknowledge(ack, db, a, ka)
