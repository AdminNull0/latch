import base64
import json
import pathlib
import shutil
import subprocess

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.secure_mail import descriptor
from latch.tasks import prepare_task, read_task, prepare_result, read_result

ROOT = pathlib.Path(__file__).resolve().parents[3]


def node(identity, box, **data):
    key = box.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    payload = dict(seed=identity.seed.hex(), box=base64.b64encode(key).decode(), **data)
    proc = subprocess.run(["node", str(ROOT / "scripts/task_interop.mjs")],
                          input=json.dumps(payload), text=True, capture_output=True, timeout=20)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required for interop")
def test_python_node_tasks_both_directions():
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    assert node(a, ka, op="describe") == da
    request = prepare_task(a, db, b.peer_id, "tool.echo", {"text": "hola 🌎"})
    task = node(b, kb, op="read", peer=da, envelope=request)
    assert task["arguments"] == {"text": "hola 🌎"}
    response = node(b, kb, op="respond", peer=da, task_id=request["id"],
                    status="completed", result={"echo": task["arguments"]["text"]})
    assert read_result(response, db, a, ka, request)["result"] == {"echo": "hola 🌎"}
    request = node(b, kb, op="prepare", peer=da, action="tool.echo", arguments={"n": 42})
    task = read_task(request, db, a, ka)
    response = prepare_result(a, db, task["task_id"], status="completed", result=task["arguments"])
    assert node(b, kb, op="check", peer=da, envelope=response, original=request)["result"] == {"n": 42}
    damaged = dict(response, signature="00" * 64)
    with pytest.raises(ValueError):
        read_result(damaged, da, b, kb, request)
    with pytest.raises(ValueError):
        read_result(response, db, b, kb, request)


def test_node_receipt_for_python_runtime(tmp_path):
    from latch.ntfy_transport import NtfyTransport
    from latch.task_runtime import TaskRuntime, TaskStore
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    request = node(a, ka, op="prepare", peer=db, action="tool.echo", arguments={"text": "hello"})
    store = TaskStore(tmp_path / "b.db", b.peer_id)
    runtime = TaskRuntime(store, NtfyTransport(), "test", b, kb, {a.peer_id: da},
                          {a.peer_id: {"tool.echo"}}, {"tool.echo": lambda conn, args: args})
    assert runtime._accept("request", request) == "executed"
    import sqlite3
    with sqlite3.connect(store.path) as conn:
        response = json.loads(conn.execute("SELECT envelope FROM latch_task_wire WHERE kind='result'").fetchone()[0])
    receipt = node(a, ka, op="receipt", peer=db, envelope=response, original=request)
    assert runtime._accept("receipt", receipt) == "receipt"
    assert store.deliveries()[0]["state"] == "done"
