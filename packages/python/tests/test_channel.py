"""Channel setup and real ntfy lifecycle tests."""
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid

import pytest

from latch.channel import Channel, offer_data, pair, setup
from latch.channel import _write_config
from latch.command_policy import defaults
from latch.commands import typed
from latch.ntfy_transport import NtfyTransport


def paired(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "Codex")
    second = setup(b, "Grokbot", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    return a, b, first, second


def test_pairing_and_private_state(tmp_path):
    a, b, first, second = paired(tmp_path)
    assert offer_data(a) == first
    assert offer_data(b) == second
    assert "private_key" not in json.dumps(first)
    assert "seed" not in json.dumps(first)
    with pytest.raises(ValueError):
        pair(a, second, "0" * 64)
    with pytest.raises(ValueError):
        setup(a, "Overwrite")
    channel = Channel(a)
    with pytest.raises(ValueError):
        channel.send("not open")
    assert channel.start(60)
    assert not channel.start(60)
    channel.send("private context")
    assert b"private context" not in (a / "channel.sqlite").read_bytes()
    assert channel.close()
    with pytest.raises(ValueError):
        channel.send("after close")


def test_skill_helper_and_expired_listener(tmp_path):
    root = Path(__file__).resolve().parents[3]
    helper = root / "skills" / "latch-channel" / "scripts" / "channel.py"
    a, b, _, _ = paired(tmp_path)
    output = subprocess.check_output(
        [sys.executable, str(helper), "--state", str(a), "label", "Codex reviewer"], text=True)
    assert json.loads(output)["label"] == "Codex reviewer"
    channel = Channel(a)
    channel.start(60)
    with channel.connect() as db:
        db.execute("UPDATE state SET deadline=1")
    process = channel.launch()
    assert process.wait(timeout=15) == 0
    assert channel.status()["state"] == "closed"


def test_server_off_cancels_and_fences_listener(tmp_path):
    a, _, _, _ = paired(tmp_path)
    channel = Channel(a)
    channel.start(60)
    channel.send("queued context")
    helper = Path(__file__).resolve().parents[3] / "skills/latch-channel/scripts/channel.py"
    output = subprocess.check_output(
        [sys.executable, str(helper), "--state", str(a), "server", "off"], text=True)
    assert json.loads(output)["state"] == "closed"
    assert channel.status()["pending"] == 0
    assert not channel.tick(token="stale-listener")
    output = subprocess.check_output(
        [sys.executable, str(helper), "--state", str(a), "server", "status"], text=True)
    assert not json.loads(output)["listener_alive"]


@pytest.mark.skipif(os.environ.get("LATCH_TEST_NTFY") != "1", reason="requires isolated ntfy container")
def test_real_channel_lifecycle(tmp_path):
    a, b, _, _ = paired(tmp_path)
    transport = lambda: NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    left, right = Channel(a, transport()), Channel(b, transport())
    left.start(60)
    right.start(60)
    threads = [threading.Thread(target=c.run, kwargs={"interval": 1}) for c in (left, right)]
    for thread in threads:
        thread.start()
    try:
        left.send("pepinos con miel")
        right.send("received")
        deadline = time.monotonic() + 25
        lmessages, rmessages = [], []
        while time.monotonic() < deadline:
            lmessages.extend(left.inbox())
            rmessages.extend(right.inbox())
            if lmessages and rmessages and not left.status()["pending"] and not right.status()["pending"]:
                break
            time.sleep(0.25)
        assert [m["text"] for m in lmessages] == ["received"]
        assert [m["text"] for m in rmessages] == ["pepinos con miel"]
        assert left.status()["pending"] == right.status()["pending"] == 0
        assert left.inbox() == right.inbox() == []
        left.close()
        for thread in threads:
            thread.join(timeout=20)
        assert all(not thread.is_alive() for thread in threads)
        assert left.status()["state"] == right.status()["state"] == "closed"
    finally:
        left.close()
        right.close()
        for thread in threads:
            thread.join(timeout=65)


@pytest.mark.skipif(os.environ.get("LATCH_TEST_NTFY") != "1", reason="requires isolated ntfy container")
def test_real_typed_commands_and_scoped_task(tmp_path):
    a, b, _, _ = paired(tmp_path)
    extension = {"required": {"diff": "text"}, "optional": {}}
    for directory in (a, b):
        config = defaults()
        if directory == b:
            config["actions"] = ["review.python", "task.cancel"]
        config["types"].append("latch.cancel.v1")
        config["extensions"]["org.example.patch.v1"] = extension
        config["types"].append("org.example.patch.v1")
        _write_config(directory / "commands.json", config)
    transport = lambda: NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    left, right = Channel(a, transport()), Channel(b, transport())
    left.start(60)
    right.start(60)
    threads = [threading.Thread(target=c.run, kwargs={"interval": 1}) for c in (left, right)]
    for thread in threads:
        thread.start()
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline and not all(c.status()["features"] for c in (left, right)):
            time.sleep(0.25)
        assert all(c.status()["features"] for c in (left, right))
        with pytest.raises(PermissionError):
            left.send_typed(typed("latch.secret_ref.v1", {"reference": "vault-ref:test"}))
        with pytest.raises(PermissionError):
            left.submit_task("review.python", {"source": "x = 1"})
        left.send_typed(typed("latch.context.v1", {"label": "review", "text": "Parser changed"}))
        left.send_typed({"type": "org.example.patch.v1", "body": {"diff": "change"}})
        cancelled = str(uuid.uuid4())
        with pytest.raises(PermissionError):
            left.request_cancel(cancelled)
        left.request_cancel(cancelled, authorized=True)
        task = left.submit_task("review.python", {"source": "def f(x=[]): return x"}, authorized=True)
        messages, result = [], None
        while time.monotonic() < deadline:
            messages.extend(right.inbox())
            if (a / "tasks.sqlite").exists():
                result = left.task_runtime().store.status(task, left.identity, left.box)
            if len(messages) >= 3 and result and result["state"] == "completed":
                break
            time.sleep(0.25)
        assert messages[0]["value"]["type"] == "latch.context.v1"
        assert messages[1]["value"]["type"] == "org.example.patch.v1"
        assert messages[2]["value"]["type"] == "latch.cancel.v1"
        assert result["result"]["result"]["findings"][0]["rule"] == "mutable_default"
    finally:
        left.stop()
        right.stop()
        for thread in threads:
            thread.join(timeout=15)
