import json
import multiprocessing
import os
import sqlite3
import pathlib
import shutil
import subprocess
import sys
import base64

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor, seal
from latch.task_runtime import TaskFailure, TaskRuntime, TaskStore


def setup_pair(tmp_path):
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    transport = NtfyTransport()
    sa, sb = TaskStore(tmp_path / "a.db", a.peer_id), TaskStore(tmp_path / "b.db", b.peer_id)
    with sqlite3.connect(sb.path) as conn:
        conn.execute("CREATE TABLE counter (n INTEGER NOT NULL)")
        conn.execute("INSERT INTO counter VALUES (0)")
    def increment(conn, args):
        if set(args) != {"amount"} or type(args["amount"]) is not int or not 1 <= args["amount"] <= 10:
            raise TaskFailure("invalid_arguments")
        conn.execute("UPDATE counter SET n=n+?", (args["amount"],))
        return {"value": conn.execute("SELECT n FROM counter").fetchone()[0]}
    ra = TaskRuntime(sa, transport, "test", a, ka, {b.peer_id: db}, {}, {})
    rb = TaskRuntime(sb, transport, "test", b, kb, {a.peer_id: da},
                     {a.peer_id: {"counter.add"}}, {"counter.add": increment})
    return a, b, ka, kb, da, db, ra, rb


def wire(runtime, kind):
    with sqlite3.connect(runtime.store.path) as conn:
        row = conn.execute("SELECT envelope FROM latch_task_wire WHERE kind=? ORDER BY rowid DESC", (kind,)).fetchone()
    return json.loads(row[0])


def counter(runtime):
    with sqlite3.connect(runtime.store.path) as conn:
        return conn.execute("SELECT n FROM counter").fetchone()[0]


def test_scoped_result_recovery_and_receipt(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    tid = ra.submit(b.peer_id, "counter.add", {"amount": 3})
    request = wire(ra, "request")
    assert rb._accept("event1", request) == "executed"
    assert rb._accept("event1", request) == "seen"
    assert rb._accept("event2", request) == "duplicate"
    assert counter(rb) == 3
    response = wire(rb, "result")
    assert ra._accept("event3", response) == "result"
    assert ra.store.status(tid, a, ka)["result"]["result"] == {"value": 3}
    # A duplicate result can trigger receipt retransmission after a lost ACK.
    receipt = wire(ra, "receipt")
    with sqlite3.connect(ra.store.path) as conn:
        conn.execute("UPDATE latch_task_wire SET state='sent' WHERE id=?", (receipt["id"],))
    assert ra._accept("event4", response) == "duplicate"
    assert next(x for x in ra.store.deliveries() if x["id"] == receipt["id"])["state"] == "pending"
    assert rb._accept("event5", receipt) == "receipt"
    assert next(x for x in rb.store.deliveries() if x["id"] == response["id"])["state"] == "done"
    ra.store = TaskStore(ra.store.path, a.peer_id)
    assert ra.store.status(tid, a, ka)["state"] == "completed"
    with sqlite3.connect(ra.store.path) as conn:
        assert b'"value"' not in conn.execute("SELECT result FROM latch_task_jobs").fetchone()[0]


def test_denied_and_failed_tasks(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    ra.submit(b.peer_id, "admin.delete", {})
    with pytest.raises(PermissionError):
        rb._accept("denied", wire(ra, "request"))
    assert counter(rb) == 0
    tid = ra.submit(b.peer_id, "counter.add", {"amount": -1})
    assert rb._accept("badargs", wire(ra, "request")) == "executed"
    assert counter(rb) == 0
    assert ra._accept("response", wire(rb, "result")) == "result"
    assert ra.store.status(tid, a, ka)["result"]["result"] == {"code": "invalid_arguments"}
    with pytest.raises(ValueError):
        TaskStore(ra.store.path, b.peer_id)


def test_scoped_cancellation_before_and_after_execution(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    task_id = ra.submit(b.peer_id, "counter.add", {"amount": 3})
    with pytest.raises(PermissionError):
        rb.cancel_incoming(a.peer_id, task_id)
    rb.grants[a.peer_id] = frozenset({"counter.add", "task.cancel"})
    assert rb.cancel_incoming(a.peer_id, task_id) == "cancelled"
    assert rb.accept("cancelled-request", wire(ra, "request")) == "executed"
    assert counter(rb) == 0
    ra.accept("cancelled-result", wire(rb, "result"))
    assert ra.store.status(task_id, a, ka)["result"]["result"] == {"code": "conflict"}
    assert rb.cancel_incoming(a.peer_id, task_id) == "completed"
    with pytest.raises(PermissionError):
        rb.cancel_incoming(b.peer_id, task_id)


@pytest.mark.skipif(shutil.which("node") is None, reason="requires Node")
def test_persisted_status_cli_in_both_languages(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    tid = ra.submit(b.peer_id, "counter.add", {"amount": 2})
    rb._accept("request", wire(ra, "request"))
    ra._accept("result", wire(rb, "result"))
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    a.save(keys / "identity.json")
    pem = ka.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
    fd = os.open(keys / "box.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    root = pathlib.Path(__file__).resolve().parents[3]
    for prefix in ([sys.executable, "-m", "latch.task_cli"],
                   ["node", str(root / "packages/node/src/task-cli.js")]):
        p = subprocess.run(prefix + ["status", "--dir", str(keys), "--store", ra.store.path, "--task-id", tid],
                           capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, p.stderr
        assert json.loads(p.stdout)["result"]["result"] == {"value": 2}


@pytest.mark.skipif(shutil.which("node") is None, reason="requires Node")
def test_local_result_key_rotation_both_directions(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    tid = ra.submit(b.peer_id, "counter.add", {"amount": 2})
    rb._accept("request", wire(ra, "request"))
    ra._accept("result", wire(rb, "result"))
    new = X25519PrivateKey.generate()
    ra.store.rotate_local_key(a, ka, new)
    assert ra.store.status(tid, a, new)["result"]["result"] == {"value": 2}
    with pytest.raises(PermissionError):
        ra.store.status(tid, a, ka)
    with pytest.raises(PermissionError):
        ra.submit(b.peer_id, "counter.add", {"amount": 1})
    with pytest.raises(ValueError):
        ra.store.rotate_local_key(a, new, ka)
    third = X25519PrivateKey.generate()
    def encoded(key):
        raw = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        return base64.b64encode(raw).decode()
    root = pathlib.Path(__file__).resolve().parents[3]
    p = subprocess.run(["node", str(root / "scripts/node_local_rotate.mjs")],
                       input=json.dumps({"path": ra.store.path, "owner": a.peer_id,
                                         "old": encoded(new), "next": encoded(third)}),
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    assert ra.store.status(tid, a, third)["result"]["result"] == {"value": 2}


@pytest.mark.skipif(os.name != "posix", reason="requires fork")
def test_crash_during_handler_rolls_back(tmp_path):
    a, b, ka, kb, da, db, ra, rb = setup_pair(tmp_path)
    ra.submit(b.peer_id, "counter.add", {"amount": 4})
    request = wire(ra, "request")
    def crash(conn, args):
        conn.execute("UPDATE counter SET n=99")
        os._exit(77)
    def child():
        rb.handlers["counter.add"] = crash
        rb._accept("event", request)
    proc = multiprocessing.get_context("fork").Process(target=child)
    proc.start()
    proc.join(10)
    assert not proc.is_alive() and proc.exitcode == 77
    assert counter(rb) == 0
    assert rb._accept("event", request) == "executed"
    assert counter(rb) == 4
