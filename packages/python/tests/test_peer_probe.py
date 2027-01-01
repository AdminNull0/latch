"""Run the two independent probe processes against a real loopback ntfy."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

from latch.channel import pair, setup


@pytest.mark.skipif(not shutil.which("ntfy") or not Path("/app/scripts/ratchet_peer_probe.py").exists(),
                    reason="requires the Docker probe image")
@pytest.mark.parametrize("recover", [False, True])
def test_peer_probe_round_trip(tmp_path, recover):
    first = setup(tmp_path / "a", "A")
    second = setup(tmp_path / "b", "B", first, first["descriptor"]["peer_id"])
    pair(tmp_path / "a", second, second["descriptor"]["peer_id"])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = subprocess.Popen(["ntfy", "serve", "--listen-http", f"127.0.0.1:{port}",
                               "--cache-file", str(tmp_path / "ntfy.sqlite")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    workers = []
    proxy = thread = None
    limited = threading.Event()
    if recover:
        upstream = f"http://127.0.0.1:{port}"
        responder_id = second["descriptor"]["peer_id"]

        class RateLimitProxy(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def forward(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if (self.command == "POST" and json.loads(body).get("sender") == responder_id
                        and not limited.is_set()):
                    limited.set()
                    self.send_response(429)
                    self.send_header("Retry-After", "2")
                    self.end_headers()
                    return
                request = urllib.request.Request(upstream + self.path, data=body or None,
                                                 method=self.command,
                                                 headers={"Content-Type": self.headers.get("Content-Type", "text/plain")})
                with urllib.request.urlopen(request, timeout=10) as response:
                    data = response.read()
                    self.send_response(response.status)
                    self.end_headers()
                    self.wfile.write(data)

            do_GET = forward
            do_POST = forward

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), RateLimitProxy)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        port = proxy.server_port
    script = [sys.executable, "/app/scripts/ratchet_peer_probe.py"]
    def command(root):
        return script + ["--state", str(root), "--local-ntfy-port", str(port)]
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/health", timeout=1).close()
                break
            except OSError:
                time.sleep(.1)
        else:
            pytest.fail("ntfy did not start")
        offer = json.loads(subprocess.check_output(command(tmp_path / "b") + ["offer"], text=True))
        responder = subprocess.Popen(command(tmp_path / "b") + ["run", "--role", "responder",
                                     "--session", offer["session"], "--seconds", "90"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        workers.append(responder)
        initiator = subprocess.Popen(command(tmp_path / "a") + ["run", "--role", "initiator",
                                     "--seconds", "90"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        workers.append(initiator)
        if recover:
            initiator.stdin.write(json.dumps(offer))
            initiator.stdin.close()
            initiator.stdin = None
            assert limited.wait(45), "expected a rate-limited responder publication"
            responder.kill()
            responder.wait(timeout=5)
            responder = subprocess.Popen(command(tmp_path / "b") + ["run", "--role", "responder",
                                         "--session", offer["session"], "--seconds", "90"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            workers.append(responder)
        out, err = initiator.communicate(None if recover else json.dumps(offer), timeout=100)
        assert initiator.returncode == 0, err
        assert json.loads(out.splitlines()[-1])["status"] == "completed"
        out, err = responder.communicate(timeout=100)
        assert responder.returncode == 0, err
        assert json.loads(out.splitlines()[-1])["signed_acks"] == 2
        if recover:
            resumed = subprocess.run(command(tmp_path / "b") + ["run", "--role", "responder",
                                     "--session", offer["session"], "--seconds", "30"],
                                     capture_output=True, text=True, timeout=15, check=True)
            assert json.loads(resumed.stdout.splitlines()[-1])["status"] == "completed"
            with sqlite3.connect(tmp_path / "b/ratchet-peer-probe/ratchet.sqlite") as db:
                assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == 2
    finally:
        for process in [*workers, server]:
            if process.poll() is None:
                process.kill()
            process.wait()
        if proxy:
            proxy.shutdown()
            proxy.server_close()
            thread.join(timeout=5)
