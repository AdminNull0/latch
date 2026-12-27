"""Exercise worker delivery with a real, isolated ntfy server."""
import json
import pathlib
import secrets
import sqlite3
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_outbox import NtfyOutbox
from latch.ntfy_transport import NtfyTransport
from latch.ntfy_worker import NtfyReceiverWorker, NtfySenderWorker, TransactionalInbox
from latch.secure_mail import descriptor, seal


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
    topic = "latch-worker-" + secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        out = NtfyOutbox(root / "out.db", a.peer_id)
        inbox = TransactionalInbox(root / "app.db", b.peer_id)
        with sqlite3.connect(root / "app.db") as conn:
            conn.execute("CREATE TABLE counter (n INTEGER NOT NULL)")
            conn.execute("INSERT INTO counter VALUES (0)")
        def authorize(conn, sender, text):
            return sender == a.peer_id and text == "increment"
        def handle(conn, sender, text):
            conn.execute("UPDATE counter SET n=n+1")
        sender = NtfySenderWorker(transport, topic, out, a, ka, da, {b.peer_id: db})
        receiver = NtfyReceiverWorker(transport, topic, inbox, b, kb, db, {a.peer_id: da},
                                      authorize, handle)
        request = seal(a, db, b.peer_id, "increment")
        mid = out.enqueue(transport, topic, request, da)
        assert sender.tick()["published"] == 1
        assert receiver.tick()["processed"] == 1
        # Restart the receiver and replay the same ntfy event.
        receiver.inbox = TransactionalInbox(root / "app.db", b.peer_id)
        assert receiver.tick() == {"processed": 0, "replayed": 0, "failed": 0}
        # Publish a new ntfy event carrying the same Latch request.
        transport.publish(topic, request, da)
        assert receiver.tick()["replayed"] == 1
        assert sender.tick()["acked"] == 1
        assert out.status(mid)["state"] == "acked"
        with sqlite3.connect(root / "app.db") as conn:
            assert conn.execute("SELECT n FROM counter").fetchone()[0] == 1
        stop = threading.Event()
        thread = threading.Thread(target=sender.run, args=(stop,), kwargs={"interval": 0.1})
        thread.start()
        time.sleep(0.2)
        stop.set()
        thread.join(12)
        assert not thread.is_alive() and sender.last_error is None
    print(json.dumps({"worker_delivery": True, "transactional_effect": 1,
                      "restart_replay": True, "signed_ack": True, "graceful_stop": True}))


if __name__ == "__main__":
    main()
