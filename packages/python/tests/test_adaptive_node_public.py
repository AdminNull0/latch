"""Opt-in real Iroh interoperability test. Run only in Docker with network access."""
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from latch.channel import Channel, setup, pair


@pytest.mark.skipif(os.environ.get("LATCH_PUBLIC_IROH") != "1", reason="requires public Iroh discovery")
def test_python_node_iroh_roundtrip(tmp_path):
    a, b = tmp_path / "python", tmp_path / "node"
    first = setup(a, "Python")
    second = setup(b, "Node", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    for root in (a, b):
        subprocess.run([sys.executable, "-m", "latch.adaptive_cli", "configure", str(root),
                        "--routes", "iroh"], check=True, capture_output=True)
    channel = Channel(a)
    channel.start()
    worker = threading.Thread(target=channel.run, kwargs={"interval": 1}, daemon=True)
    worker.start()
    peer = subprocess.Popen(["node", str(Path(__file__).resolve().parents[2] / "node/test/adaptive-peer.mjs"), str(b)],
                            env={**os.environ, "LATCH_PYTHON": sys.executable},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sent = False
    received = False
    try:
        deadline = time.monotonic() + 150
        next_report = time.monotonic() + 15
        while time.monotonic() < deadline and peer.poll() is None:
            if time.monotonic() >= next_report:
                status = channel.status()
                print({"remote": status["remote"], "pending": status["pending"],
                       "exhausted": status["exhausted"], "listener_error": status["listener_error"],
                       "sent": sent, "received": received}, flush=True)
                next_report = time.monotonic() + 15
            if not sent and channel.status()["remote"]:
                try:
                    channel.send("python probe")
                    sent = True
                except ValueError:
                    pass  # Negotiation may still be in progress.
            for message in channel.inbox():
                assert message["value"]["body"]["text"] == "node probe"
                received = True
            if received and peer.poll() is not None:
                break
            time.sleep(0.5)
        stdout, stderr = peer.communicate(timeout=10)
        assert peer.returncode == 0, stderr.decode()[-2000:]
        # The peer can exit immediately after its final ACK, between polls.
        for message in channel.inbox():
            assert message["value"]["body"]["text"] == "node probe"
            received = True
        assert sent and received
    finally:
        if peer.poll() is None:
            peer.kill()
            peer.wait()
        channel.stop()
        worker.join(timeout=50)
