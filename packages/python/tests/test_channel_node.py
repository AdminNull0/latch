"""Cross-runtime channel tests against the isolated ntfy container."""
import json
import os
from pathlib import Path
import subprocess
import time

import pytest

from latch.channel import Channel, pair, setup, _write_config
from latch.command_policy import defaults
from latch.ntfy_transport import NtfyTransport

ROOT = Path(__file__).resolve().parents[3]
CLI = ROOT / "packages/node/src/channel-cli.js"
PEER = ROOT / "packages/node/test/channel-peer.mjs"


def test_python_node_schema_fingerprints():
    from latch.commands import TypeRegistry
    registry = TypeRegistry()
    registry.register("org.example.patch.v1", {"diff": "text", "name": "label"})
    names = ["latch.message.v1", "latch.context.v1", "org.example.patch.v1"]
    code = ("import {TypeRegistry} from './packages/node/src/commands.js';"
            "const r=new TypeRegistry();r.register('org.example.patch.v1',{name:'label',diff:'text'});"
            "console.log(JSON.stringify(r.fingerprints(JSON.parse(process.argv[1]))))")
    actual = subprocess.check_output(["node", "--input-type=module", "-e", code, json.dumps(names)], cwd=ROOT, text=True)
    assert json.loads(actual) == registry.fingerprints(names)


@pytest.mark.skipif(os.environ.get("LATCH_TEST_NTFY") != "1", reason="requires isolated ntfy container")
def test_python_node_persistent_channel(tmp_path):
    a, b = tmp_path / "python", tmp_path / "node"
    offer = setup(a, "Python")
    offer_file = tmp_path / "offer.json"
    offer_file.write_text(json.dumps(offer), encoding="utf-8")
    output = subprocess.check_output(["node", str(CLI), "--state", str(b), "join", "--label", "Node",
                                      "--offer", str(offer_file), "--expected-peer-id",
                                      offer["descriptor"]["peer_id"]], text=True)
    remote = json.loads(output)
    pair(a, remote, remote["descriptor"]["peer_id"])
    for directory in (a, b):
        policy = defaults()
        policy["actions"] = ["tool.echo"]
        policy["extensions"]["org.example.patch.v1"] = {"required": {"diff": "text"}, "optional": {}}
        policy["types"].append("org.example.patch.v1")
        _write_config(directory / "commands.json", policy)
    left = Channel(a, NtfyTransport("http://127.0.0.1:8080", allow_local_http=True))
    left.start(60)
    import threading
    thread = threading.Thread(target=left.run, kwargs={"interval": 1})
    thread.start()
    process = subprocess.Popen(["node", str(PEER), str(b), "run"], stderr=subprocess.PIPE, text=True)
    right = None
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(process.stderr.read())
            if (b / "channel.sqlite").exists():
                right = Channel(b, NtfyTransport("http://127.0.0.1:8080", allow_local_http=True))
                if left.status()["remote_types"] and right.status()["remote_types"]:
                    break
            time.sleep(0.25)
        assert right and left.status()["remote_types"] and right.status()["remote_types"]
        left.send_typed({"type": "org.example.patch.v1", "body": {"diff": "Python patch"}})
        subprocess.check_output(["node", str(PEER), str(b), "send"], text=True)
        task = left.submit_task("tool.echo", {"text": "from Python"}, authorized=True)
        node_task = json.loads(subprocess.check_output(["node", str(PEER), str(b), "task"], text=True))["id"]
        received, node_received, result, node_result = [], [], None, None
        while time.monotonic() < deadline:
            received.extend(left.inbox())
            node_received.extend(json.loads(subprocess.check_output(["node", str(PEER), str(b), "inbox"], text=True)))
            result = left.task_runtime().store.status(task, left.identity, left.box)
            node_result = right.task_runtime().store.status(node_task, right.identity, right.box)
            if received and node_received and result["state"] == node_result["state"] == "completed":
                break
            time.sleep(0.5)
        assert received[0]["value"]["body"]["text"] == "Node context"
        assert node_received[0]["value"]["body"]["diff"] == "Python patch"
        assert result["result"]["result"] == {"text": "from Python"}
        assert node_result["result"]["result"] == {"text": "echo"}
        policy = defaults()
        policy["extensions"]["org.example.patch.v1"] = {"required": {"diff": "label"}, "optional": {}}
        policy["types"].append("org.example.patch.v1")
        _write_config(b / "commands.json", policy)
        deadline = time.monotonic() + 15
        from latch.commands import TypeRegistry
        changed = TypeRegistry()
        changed.register("org.example.patch.v1", {"diff": "label"})
        expected = changed.fingerprints(["org.example.patch.v1"])["org.example.patch.v1"]
        while time.monotonic() < deadline and left.status()["remote_types"].get("org.example.patch.v1") != expected:
            time.sleep(0.25)
        assert left.status()["remote_types"]["org.example.patch.v1"] == expected
        with pytest.raises(PermissionError):
            left.send_typed({"type": "org.example.patch.v1", "body": {"diff": "blocked"}})
    finally:
        left.stop()
        if right:
            right.stop()
        thread.join(timeout=15)
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
