"""Real ntfy delivery through a stoppable local TCP connection."""
import json
import pathlib
import secrets
import select
import socket
import socketserver
import sqlite3
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor
from latch.task_runtime import TaskRuntime, TaskStore
from latch.review import review_python


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("127.0.0.1", 8080), timeout=3) as upstream:
            peers = (self.request, upstream)
            while True:
                readable, _, _ = select.select(peers, (), (), 10)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is self.request else self.request).sendall(data)


class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_proxy():
    server = Proxy(("127.0.0.1", 8081), Forward)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_proxy(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(5)


def main():
    direct = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    for _ in range(50):
        try:
            with direct.opener.open(direct.origin + "/v1/health", timeout=2):
                break
        except OSError:
            time.sleep(0.2)
    else:
        raise RuntimeError("local ntfy unavailable")
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    transport = NtfyTransport("http://127.0.0.1:8081", allow_local_http=True)
    topic = "latch-task-runtime-" + secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as tmp:
        pa, pb = pathlib.Path(tmp) / "a.db", pathlib.Path(tmp) / "b.db"
        def increment(conn, args):
            if args != {"amount": 3}:
                raise ValueError("invalid arguments")
            conn.execute("UPDATE counter SET n=n+3")
            return {"value": conn.execute("SELECT n FROM counter").fetchone()[0]}
        def sender():
            return TaskRuntime(TaskStore(pa, a.peer_id), transport, topic, a, ka, {b.peer_id: db}, {}, {})
        def receiver():
            return TaskRuntime(TaskStore(pb, b.peer_id), transport, topic, b, kb, {a.peer_id: da},
                               {a.peer_id: {"counter.add", "review.python"}},
                               {"counter.add": increment, "review.python": review_python})
        ra, rb = sender(), receiver()
        with sqlite3.connect(pb) as conn:
            conn.execute("CREATE TABLE counter(n INTEGER NOT NULL)")
            conn.execute("INSERT INTO counter VALUES (0)")
        tid = ra.submit(b.peer_id, "counter.add", {"amount": 3})
        # The connection is genuinely unavailable. The request stays on disk.
        assert ra.dispatch()["retry"] == 1
        ra = sender()
        with sqlite3.connect(pa) as conn:
            conn.execute("UPDATE latch_task_wire SET next_at=0")
        server, thread = start_proxy()
        try:
            assert ra.dispatch()["published"] == 1
            assert rb.tick()["executed"] == 1
            # Reopen the receiver and retransmit the result before the sender polls.
            rb = receiver()
            with sqlite3.connect(pb) as conn:
                conn.execute("UPDATE latch_task_wire SET next_at=0 WHERE kind='result'")
            assert rb.dispatch()["published"] == 1
            ra = sender()
            stats = ra.tick()
            assert stats["result"] == 1 and stats["duplicate"] == 1
            assert rb.tick()["receipt"] == 1
            assert ra.store.status(tid, a, ka)["result"]["result"] == {"value": 3}
            with sqlite3.connect(pb) as conn:
                assert conn.execute("SELECT n FROM counter").fetchone()[0] == 3
            assert next(x for x in rb.store.deliveries() if x["kind"] == "result")["state"] == "done"
            review_id = ra.submit(b.peer_id, "review.python", {"source": "def f(items=[]):\n    return items\n"})
            assert ra.dispatch()["published"] == 1
            assert rb.tick()["executed"] == 1
            assert ra.tick()["result"] == 1
            assert rb.tick()["receipt"] == 1
            assert ra.store.status(review_id, a, ka)["result"]["result"] == {
                "findings": [{"rule": "mutable_default", "line": 1}]}
        finally:
            stop_proxy(server, thread)
    print(json.dumps({"scoped_task": True, "connection_recovered": True, "result_replayed": True,
                      "effect_count": 1, "signed_receipt": True, "source_review": True}))


if __name__ == "__main__":
    main()
