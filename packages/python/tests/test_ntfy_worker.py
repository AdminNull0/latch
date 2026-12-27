import multiprocessing
import os
import sqlite3

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_worker import TransactionalInbox
from latch.secure_mail import descriptor, seal


def setup_inbox(tmp_path):
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    path = tmp_path / "application.db"
    inbox = TransactionalInbox(path, b.peer_id)
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE counters (n INTEGER NOT NULL)")
        conn.execute("INSERT INTO counters VALUES (0)")
    return a, b, da, kb, seal(a, db, b.peer_id, "increment"), inbox, path


def allow(db, sender, text):
    return text == "increment"


def increment(db, sender, text):
    db.execute("UPDATE counters SET n=n+1")


def count(path):
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT n FROM counters").fetchone()[0]


def test_transactional_replay_and_denial(tmp_path):
    a, b, da, kb, request, inbox, path = setup_inbox(tmp_path)
    ack, fresh = inbox.process(request, da, b, kb, allow, increment)
    assert fresh and count(path) == 1
    again, fresh = TransactionalInbox(path, b.peer_id).process(request, da, b, kb, allow, increment)
    assert not fresh and again == ack and count(path) == 1
    with pytest.raises(PermissionError):
        inbox.process(request, da, b, kb, lambda *_: False, increment)
    with pytest.raises(ValueError):
        TransactionalInbox(path, a.peer_id)


def test_rollback_and_sql_boundaries(tmp_path):
    _, b, da, kb, request, inbox, path = setup_inbox(tmp_path)
    def broken(db, sender, text):
        increment(db, sender, text)
        raise RuntimeError("failure")
    with pytest.raises(RuntimeError):
        inbox.process(request, da, b, kb, allow, broken)
    assert count(path) == 0
    def commit_early(db, sender, text):
        increment(db, sender, text)
        db.commit()
    with pytest.raises(sqlite3.DatabaseError):
        inbox.process(request, da, b, kb, allow, commit_early)
    assert count(path) == 0
    with pytest.raises(sqlite3.DatabaseError):
        inbox.process(request, da, b, kb, lambda db, *_: db.execute("DELETE FROM counters"), increment)
    def alter_receipts(db, sender, text):
        db.execute("DELETE FROM latch_receipts")
    with pytest.raises(sqlite3.DatabaseError):
        inbox.process(request, da, b, kb, allow, alter_receipts)
    assert inbox.process(request, da, b, kb, allow, increment)[1]
    assert count(path) == 1


@pytest.mark.skipif(os.name != "posix", reason="requires fork for abrupt process termination")
def test_process_crash_before_and_after_commit(tmp_path):
    _, b, da, kb, request, inbox, path = setup_inbox(tmp_path)
    ctx = multiprocessing.get_context("fork")
    def crash_before():
        def handler(db, sender, text):
            increment(db, sender, text)
            os._exit(77)
        inbox.process(request, da, b, kb, allow, handler)
    def crash_after():
        inbox.process(request, da, b, kb, allow, increment)
        os._exit(78)
    for target, exitcode, expected in ((crash_before, 77, 0), (crash_after, 78, 1)):
        proc = ctx.Process(target=target)
        proc.start()
        proc.join(10)
        assert not proc.is_alive() and proc.exitcode == exitcode
        assert count(path) == expected
    _, fresh = inbox.process(request, da, b, kb, allow, increment)
    assert not fresh and count(path) == 1
