"""Run the two independent probe processes against a real loopback ntfy."""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from latch.channel import pair, setup


@pytest.mark.skipif(not shutil.which("ntfy") or not Path("/app/scripts/ratchet_peer_probe.py").exists(),
                    reason="requires the Docker probe image")
def test_peer_probe_round_trip(tmp_path):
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
        out, err = initiator.communicate(json.dumps(offer), timeout=100)
        assert initiator.returncode == 0, err
        assert json.loads(out)["status"] == "completed"
        out, err = responder.communicate(timeout=100)
        assert responder.returncode == 0, err
        assert json.loads(out)["signed_acks"] == 2
    finally:
        for process in [*workers, server]:
            if process.poll() is None:
                process.kill()
            process.wait()
