"""Real Node/Python A2A exchange via an isolated ntfy container."""
import base64
import json
import pathlib
import secrets
import subprocess
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.agent import Agent
from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor

ROOT = pathlib.Path(__file__).resolve().parents[1]


def node(identity, box, **data):
    key = box.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    payload = dict(seed=identity.seed.hex(), box=base64.b64encode(key).decode(), **data)
    proc = subprocess.run(["node", str(ROOT / "scripts/task_interop.mjs")],
                          input=json.dumps(payload), text=True, capture_output=True, timeout=30)
    if proc.returncode:
        raise RuntimeError("Node task operation failed")
    return json.loads(proc.stdout)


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
    python = Agent(a, ka, da, transport)
    topic = "latch-a2a-" + secrets.token_hex(16)
    # Node delegates to Python, which explicitly authorizes this echo action.
    request = node(b, kb, op="delegate", topic=topic, peer=da, action="tool.echo", arguments={"text": "hello"})
    incoming = transport.read_envelopes(topic, a.peer_id, {b.peer_id: db})
    task = python.read_task(incoming[0], db)
    assert task["action"] == "tool.echo"
    python.respond(topic, db, task["task_id"], status="completed", result=task["arguments"])
    responses = node(b, kb, op="poll", topic=topic, peer=da)
    assert node(b, kb, op="check", peer=da, envelope=responses[0], original=request)["result"] == {"text": "hello"}
    # Python delegates to Node, which explicitly authorizes this echo action.
    request = python.delegate(topic, db, "tool.echo", {"text": "world"})
    incoming = node(b, kb, op="poll", topic=topic, peer=da)
    tasks = []
    for envelope in incoming:
        try:
            task = node(b, kb, op="read", peer=da, envelope=envelope)
            if task["task_id"] == request["id"] and task["action"] == "tool.echo":
                tasks.append(task)
        except RuntimeError:
            pass
    assert len(tasks) == 1
    node(b, kb, op="reply", topic=topic, peer=da, task_id=tasks[0]["task_id"],
         status="completed", result=tasks[0]["arguments"])
    responses = transport.read_envelopes(topic, a.peer_id, {b.peer_id: db})
    results = []
    for envelope in responses:
        try:
            results.append(python.read_result(envelope, db, request))
        except ValueError:
            pass
    assert len(results) == 1 and results[0]["result"] == {"text": "world"}
    print(json.dumps({"node_to_python": True, "python_to_node": True, "signed_results": True}))


if __name__ == "__main__":
    main()
