"""Concurrent adaptive channels against the isolated Docker ntfy service."""
import json
import os
import threading
import time

import pytest

from latch.adaptive import AdaptiveTransport
from latch.channel import Channel, pair, setup
from latch.ntfy_transport import NtfyTransport


@pytest.mark.skipif(os.environ.get("LATCH_TEST_NTFY") != "1", reason="requires isolated ntfy container")
def test_concurrent_adaptive_channels(tmp_path):
    channels = []
    for index in range(3):
        a, b = tmp_path / str(index) / "a", tmp_path / str(index) / "b"
        first = setup(a, "A")
        second = setup(b, "B", first, first["descriptor"]["peer_id"])
        pair(a, second, second["descriptor"]["peer_id"])
        for root in (a, b):
            (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["ntfy"]}))
            transport = AdaptiveTransport(root)
            transport.ntfy = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
            channels.append(Channel(root, transport))
    for channel in channels:
        channel.start(180)
    workers = [threading.Thread(target=c.run, kwargs={"interval": 1}, daemon=True) for c in channels]
    for worker in workers:
        worker.start()
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not all(c.status()["features"] for c in channels):
            time.sleep(0.25)
        assert all(c.status()["features"] for c in channels)
        expected = [set() for _ in channels]
        for i, channel in enumerate(channels):
            for n in range(4):
                message = f"channel-{i}-message-{n}"
                channel.send(message)
                expected[i ^ 1].add(message)
        received = [set() for _ in channels]
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            for i, channel in enumerate(channels):
                for message in channel.inbox():
                    value = message["value"]["body"]["text"]
                    assert value not in received[i]
                    received[i].add(value)
            if received == expected and all(c.status()["pending"] == 0 for c in channels):
                break
            time.sleep(0.25)
        assert received == expected
        assert all(c.status()["pending"] == 0 for c in channels)
    finally:
        for channel in channels:
            channel.close()
        for worker in workers:
            worker.join(timeout=20)
        assert all(not worker.is_alive() for worker in workers)


@pytest.mark.skipif(os.environ.get("LATCH_TEST_NTFY") != "1", reason="requires isolated ntfy container")
def test_real_ntfy_fallback_when_iroh_has_no_network(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    channels = []
    for root in (a, b):
        (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh", "ntfy"]}))
        transport = AdaptiveTransport(root)
        transport.ntfy = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
        channels.append(Channel(root, transport))
    for channel in channels:
        channel.start(180)
    workers = [threading.Thread(target=c.run, kwargs={"interval": 1}, daemon=True) for c in channels]
    for worker in workers:
        worker.start()
    try:
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline and not all(c.status()["features"] for c in channels):
            time.sleep(0.5)
        assert all(c.status()["features"] for c in channels)
        channels[0].send("fallback probe")
        received = []
        while time.monotonic() < deadline:
            received.extend(channels[1].inbox())
            if received and channels[0].status()["pending"] == 0:
                break
            time.sleep(0.5)
        assert [m["value"]["body"]["text"] for m in received] == ["fallback probe"]
        assert channels[0].status()["pending"] == 0
        for channel in channels:
            db = channel.transport.db()
            try:
                attempts = db.execute("SELECT route,outcome FROM attempts").fetchall()
            finally:
                db.close()
            assert any(route == "iroh" and outcome in ("timeout", "unavailable") for route, outcome in attempts)
            assert ("ntfy", "accepted") in attempts
    finally:
        for channel in channels:
            channel.close()
        for worker in workers:
            worker.join(timeout=35)
        assert all(not worker.is_alive() for worker in workers)
