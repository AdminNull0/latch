"""Kill a real process inside a ratchet SQLite transaction."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

pytest.importorskip("vodozemac", reason="requires the ratchet extra")
from latch.channel import Channel, pair, setup
from latch.ratchet import RatchetStore


WORKER = r"""
import json, os, sqlite3, sys
from latch.channel import Channel
from latch.ratchet import RatchetStore
root, operation, session = sys.argv[1:]
original = sqlite3.connect
def connect(*args, **kwargs):
    db = original(*args, **kwargs)
    db.create_function("test_crash", 0, lambda: os._exit(97))
    return db
sqlite3.connect = connect
c = Channel(root)
store = RatchetStore(c.root / "ratchet", c.identity, c.box, c.peer)
if operation == "send":
    store.send(session, "must roll back")
else:
    store.receive(json.load(sys.stdin))
"""


@pytest.mark.parametrize("operation", ["send", "receive"])
def test_process_death_during_transaction_rolls_back(tmp_path, operation):
    first = setup(tmp_path / "a", "A")
    second = setup(tmp_path / "b", "B", first, first["descriptor"]["peer_id"])
    pair(tmp_path / "a", second, second["descriptor"]["peer_id"])
    a, b = Channel(tmp_path / "a"), Channel(tmp_path / "b")
    def store(c):
        return RatchetStore(c.root / "ratchet", c.identity, c.box, c.peer)
    sender, receiver = store(a), store(b)
    session = sender.start(receiver.offer())
    initial = sender.send(session, "initial")
    receiver.receive(initial)
    envelope = sender.send(session, "after crash") if operation == "receive" else None
    target = sender if operation == "send" else receiver
    table = "outbox" if operation == "send" else "inbox"
    with target._db() as db:
        before = db.execute("SELECT session FROM sessions WHERE id=?", (session,)).fetchone()[0]
        count = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        db.execute(f"CREATE TRIGGER crash_insert BEFORE INSERT ON {table} "
                   "BEGIN SELECT test_crash(); END")
    root = a.root if operation == "send" else b.root
    child = subprocess.run([sys.executable, "-c", WORKER, str(root), operation, session],
                           input=json.dumps(envelope), text=True, timeout=30)
    assert child.returncode == 97
    with target._db() as db:
        assert db.execute("SELECT session FROM sessions WHERE id=?", (session,)).fetchone()[0] == before
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == count
        db.execute("DROP TRIGGER crash_insert")
    if operation == "send":
        envelope = sender.send(session, "after crash")
    assert receiver.receive(envelope) == envelope["id"]
    assert receiver.pending()[-1]["text"] == "after crash"
