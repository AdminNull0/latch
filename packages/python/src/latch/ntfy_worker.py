"""Local delivery workers and transactional, SQLite-backed request processing."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing

from cryptography.exceptions import InvalidTag

from .secure_mail import (_private_database, canonical, open_envelope, seal,
                          verify_descriptor, verify_envelope)


class TransactionalInbox:
    """Commit application SQL and the signed receipt in one SQLite transaction.

    authorize and handle are trusted local callbacks. Both receive the same
    connection. Their effects must be confined to this database.
    """

    def __init__(self, path, owner_peer_id):
        verify_descriptor_id = isinstance(owner_peer_id, str) and len(owner_peer_id) == 64
        if not verify_descriptor_id or any(c not in "0123456789abcdef" for c in owner_peer_id):
            raise ValueError("invalid owner")
        self.path, self.owner = str(path), owner_peer_id
        _private_database(self.path)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS latch_owner (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS latch_receipts (
                    sender TEXT, id TEXT, digest TEXT NOT NULL, ack TEXT NOT NULL,
                    expires INTEGER NOT NULL, PRIMARY KEY(sender,id));
                CREATE TABLE IF NOT EXISTS latch_seen (
                    event TEXT PRIMARY KEY, expires INTEGER NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO latch_owner VALUES (1,?)", (self.owner,))
            if db.execute("SELECT peer FROM latch_owner WHERE singleton=1").fetchone()[0] != self.owner:
                raise ValueError("inbox owner mismatch")
            db.commit()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _application_sql(action, arg1, arg2, database, source):
        allowed = (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT,
                   sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_FUNCTION,
                   sqlite3.SQLITE_RECURSIVE)
        if action not in allowed or database not in (None, "main"):
            return sqlite3.SQLITE_DENY
        if action in (sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE,
                      sqlite3.SQLITE_DELETE) and (arg1 or "").lower().startswith(("latch_", "sqlite_")):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    @classmethod
    def _authorization_sql(cls, action, arg1, arg2, database, source):
        if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
            return sqlite3.SQLITE_DENY
        return cls._application_sql(action, arg1, arg2, database, source)

    def process(self, envelope, sender_descriptor, identity, box_key, authorize, handle):
        if identity.peer_id != self.owner:
            raise ValueError("inbox owner mismatch")
        plaintext = open_envelope(envelope, sender_descriptor, identity, box_key)
        digest = hashlib.sha256(canonical(envelope)).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            # Authorization is evaluated on every delivery, including replays.
            db.set_authorizer(self._authorization_sql)
            try:
                if authorize(db, envelope["sender"], plaintext) is not True:
                    raise PermissionError("request denied")
            finally:
                db.set_authorizer(None)
            row = db.execute("SELECT digest,ack FROM latch_receipts WHERE sender=? AND id=?",
                             (envelope["sender"], envelope["id"])).fetchone()
            if row:
                if row[0] != digest:
                    raise ValueError("conflicting request ID")
                ack = json.loads(row[1])
                db.commit()
                return ack, False
            db.execute("DELETE FROM latch_receipts WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT COUNT(*) FROM latch_receipts").fetchone()[0] >= 100000:
                raise ValueError("receipt capacity exceeded")
            db.set_authorizer(self._application_sql)
            try:
                handle(db, envelope["sender"], plaintext)
            finally:
                db.set_authorizer(None)
            payload = canonical({"type": "latch.ack.v1", "in_reply_to": envelope["id"],
                                 "status": "received"}).decode("ascii")
            ack = seal(identity, sender_descriptor, envelope["sender"], payload)
            db.execute("INSERT INTO latch_receipts VALUES (?,?,?,?,?)",
                       (envelope["sender"], envelope["id"], digest, canonical(ack).decode("ascii"),
                        envelope["expires"]))
            db.commit()
            return ack, True

    @staticmethod
    def _event_key(origin, topic, event_id, envelope):
        return hashlib.sha256(canonical([origin, topic, event_id, envelope])).hexdigest()

    def event_seen(self, origin, topic, event_id, envelope):
        key = self._event_key(origin, topic, event_id, envelope)
        with closing(self._connect()) as db:
            return db.execute("SELECT 1 FROM latch_seen WHERE event=?", (key,)).fetchone() is not None

    def mark_event(self, origin, topic, event_id, envelope):
        key = self._event_key(origin, topic, event_id, envelope)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM latch_seen WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT COUNT(*) FROM latch_seen").fetchone()[0] >= 100000:
                raise ValueError("event store capacity exceeded")
            db.execute("INSERT OR IGNORE INTO latch_seen VALUES (?,?)", (key, envelope["expires"]))
            db.commit()


class _Worker:
    def run(self, stop_event, *, interval=5):
        """Run until a threading.Event is set. Each tick uses bounded network timeouts."""
        if not isinstance(interval, (int, float)) or not 0.1 <= interval <= 300:
            raise ValueError("invalid polling interval")
        while not stop_event.is_set():
            try:
                self.last_stats = self.tick()
                self.last_error = None
            except (OSError, ValueError, sqlite3.Error) as exc:
                # Transport/database failures leave durable state available for retry.
                self.last_error = type(exc).__name__
            stop_event.wait(interval)


class NtfySenderWorker(_Worker):
    def __init__(self, transport, topic, outbox, identity, box_key, own_descriptor, trusted_senders):
        verify_descriptor(own_descriptor, identity.peer_id)
        if outbox.owner != identity.peer_id:
            raise ValueError("outbox owner mismatch")
        transport._url(topic)
        self.transport, self.topic, self.outbox = transport, topic, outbox
        self.identity, self.box_key, self.descriptor = identity, box_key, own_descriptor
        self.trusted = trusted_senders

    def tick(self):
        stats = {"published": 0, "retry": 0, "failed": 0, "acked": 0, "rejected": 0}
        for item in self.outbox.dispatch_due(self.transport, self.descriptor, topic=self.topic):
            stats[item["outcome"]] += 1
        for envelope in self.transport.read_envelopes(self.topic, self.identity.peer_id, self.trusted):
            try:
                if self.outbox.acknowledge(envelope, self.trusted[envelope["sender"]],
                                           self.identity, self.box_key):
                    stats["acked"] += 1
            except (ValueError, KeyError, InvalidTag):
                stats["rejected"] += 1
        return stats


class NtfyReceiverWorker(_Worker):
    def __init__(self, transport, topic, inbox, identity, box_key, own_descriptor,
                 trusted_senders, authorize, handle):
        verify_descriptor(own_descriptor, identity.peer_id)
        if inbox.owner != identity.peer_id:
            raise ValueError("inbox owner mismatch")
        transport._url(topic)
        self.transport, self.topic, self.inbox = transport, topic, inbox
        self.identity, self.box_key, self.descriptor = identity, box_key, own_descriptor
        self.trusted, self.authorize, self.handle = trusted_senders, authorize, handle

    def tick(self):
        stats = {"processed": 0, "replayed": 0, "failed": 0}
        for event_id, envelope in self.transport.read_events(self.topic, self.identity.peer_id, self.trusted):
            try:
                if self.inbox.event_seen(self.transport.origin, self.topic, event_id, envelope):
                    continue
                ack, fresh = self.inbox.process(envelope, self.trusted[envelope["sender"]],
                                                self.identity, self.box_key, self.authorize, self.handle)
                self.transport.publish(self.topic, ack, self.descriptor)
                self.inbox.mark_event(self.transport.origin, self.topic, event_id, envelope)
                stats["processed" if fresh else "replayed"] += 1
            except Exception:
                # A failed handler rolls back. Never acknowledge failed processing.
                # A failed publish leaves a receipt for the next poll.
                stats["failed"] += 1
        return stats
