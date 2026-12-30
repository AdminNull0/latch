"""Docker integration tests for route deadlines and listener recovery."""
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import uuid

import pytest

from latch.adaptive import AdaptiveTransport
from latch.channel import Channel, pair, setup
from latch.iroh_bridge import material
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import seal


def pair_states(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    return a, b


def test_fast_fallback_and_metrics(tmp_path):
    a, _ = pair_states(tmp_path)
    (a / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh", "ntfy"]}))
    class Server(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"event": "message", "topic": "test", "id": "ok"}).encode())
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        transport = AdaptiveTransport(a)
        transport.ntfy = NtfyTransport("http://127.0.0.1:" + str(server.server_port), allow_local_http=True)
        identity, public, peer = material(a)
        env = seal(identity, peer, peer["peer_id"], "test")
        start = time.monotonic()
        assert transport.publish("test", env, public) == "ok"
        assert time.monotonic() - start < 18
        with closing(transport.db()) as db:
            rows = db.execute("SELECT route,outcome FROM attempts ORDER BY seq").fetchall()
        assert rows[-1] == ("ntfy", "accepted")
        assert rows[0][0] == "iroh" and rows[0][1] in ("unavailable", "timeout")
        assert not transport._available("iroh", "send")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_ack_queue_coalesces_repeated_receipts(tmp_path):
    a, _ = pair_states(tmp_path)
    channel = Channel(a)
    reply = str(uuid.uuid4())
    with closing(channel.connect()) as db, db:
        channel._queue_ack(db, reply)
        channel._queue_ack(db, reply)
        assert db.execute("SELECT count(*) FROM outgoing WHERE control=1").fetchone()[0] == 1
        db.execute("UPDATE outgoing SET attempts=12 WHERE control=1")
        db.execute("UPDATE ack_queue SET queued=queued-16")
        channel._queue_ack(db, reply)
        assert db.execute("SELECT count(*) FROM outgoing WHERE control=1").fetchone()[0] == 2


@pytest.mark.skipif(os.name != "posix", reason="Docker POSIX process recovery")
@pytest.mark.parametrize("runtime", ["python", "node"])
def test_supervisor_restarts_killed_listener(tmp_path, runtime):
    a, _ = pair_states(tmp_path)
    channel = Channel(a)
    channel.start(seconds=120)
    root = Path(__file__).resolve().parents[3]
    cmd = ([sys.executable, "-m", "latch.channel", "--state", str(a), "_supervise"] if runtime == "python"
           else ["node", str(root / "packages/node/src/channel-cli.js"), "--state", str(a), "_supervise"])
    worker = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def child_after(previous):
            end = time.monotonic() + 25
            while time.monotonic() < end and worker.poll() is None:
                with closing(channel.connect()) as db:
                    row = db.execute("SELECT child_pid FROM supervisor").fetchone()
                    listener = db.execute("SELECT token FROM listener").fetchone()
                if row[0] and row[0] != previous and listener[0]:
                    return row[0]
                time.sleep(0.2)
            pytest.fail("supervisor did not start the listener")
        first = child_after(None)
        os.kill(first, signal.SIGKILL)
        second = child_after(first)
        assert second != first
        assert channel.status()["listener_restarts"] >= 1
    finally:
        channel.stop()
        try:
            worker.wait(timeout=10)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()
