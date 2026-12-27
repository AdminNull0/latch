"""Durable, bounded retry queue for ntfy envelopes and signed acknowledgements."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
import urllib.error
from contextlib import closing

from .secure_mail import (_private_database, canonical, open_envelope,
                          seal, verify_descriptor, verify_envelope)

_PEER = re.compile(r"[0-9a-f]{64}\Z")
_LEASE_SECONDS = 30


class NtfyOutbox:
    """One private database per sender. Call dispatch_due from an operator loop."""

    def __init__(self, path, owner_peer_id, *, max_attempts=12, retry_seconds=5):
        if not isinstance(owner_peer_id, str) or not _PEER.fullmatch(owner_peer_id):
            raise ValueError("invalid owner")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 100:
            raise ValueError("invalid attempt limit")
        if type(retry_seconds) is not int or not 1 <= retry_seconds <= 300:
            raise ValueError("invalid retry interval")
        self.path, self.owner = str(path), owner_peer_id
        self.max_attempts, self.retry_seconds = max_attempts, retry_seconds
        _private_database(self.path)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS owner (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                                                  peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (
                    id TEXT PRIMARY KEY, recipient TEXT NOT NULL, origin TEXT NOT NULL,
                    topic TEXT NOT NULL, envelope TEXT, digest TEXT NOT NULL,
                    expires INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    next_at INTEGER NOT NULL, lease TEXT, lease_until INTEGER NOT NULL DEFAULT 0);
                CREATE INDEX IF NOT EXISTS outbox_due ON outbox(state,origin,next_at);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO owner VALUES (1,?)", (self.owner,))
            if db.execute("SELECT peer FROM owner WHERE singleton=1").fetchone()[0] != self.owner:
                raise ValueError("outbox owner mismatch")
            db.commit()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        db.row_factory = sqlite3.Row
        return db

    def enqueue(self, transport, topic, envelope, sender_descriptor):
        verify_descriptor(sender_descriptor, self.owner)
        verify_envelope(envelope, sender_descriptor)
        if envelope["sender"] != self.owner:
            raise ValueError("sender mismatch")
        transport._url(topic)
        encoded = canonical(envelope)
        if len(encoded) > 4096:
            raise ValueError("envelope exceeds ntfy message limit")
        digest = hashlib.sha256(encoded).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT digest,origin,topic FROM outbox WHERE id=?",
                                  (envelope["id"],)).fetchone()
            if existing:
                if tuple(existing) != (digest, transport.origin, topic):
                    raise ValueError("conflicting message ID")
                db.commit()
                return envelope["id"]
            if db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] >= 100000:
                raise ValueError("outbox capacity exceeded")
            db.execute("INSERT INTO outbox(id,recipient,origin,topic,envelope,digest,expires,state,next_at)"
                       " VALUES (?,?,?,?,?,?,?,'pending',?)",
                       (envelope["id"], envelope["recipient"], transport.origin, topic,
                        encoded.decode("ascii"), digest, envelope["expires"], int(time.time())))
            db.commit()
        return envelope["id"]

    def _claim(self, origin, topic=None):
        now, token = int(time.time()), secrets.token_hex(16)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE outbox SET state='expired',envelope=NULL,lease=NULL WHERE"
                       " state IN ('pending','exhausted') AND expires<=?", (now,))
            # A crash after claiming counts as an attempt.
            db.execute("UPDATE outbox SET state='exhausted',lease=NULL WHERE state='pending'"
                       " AND attempts>=? AND lease_until<=?", (self.max_attempts, now))
            row = db.execute("SELECT * FROM outbox WHERE state='pending' AND origin=?"
                             " AND (? IS NULL OR topic=?) AND next_at<=? AND lease_until<=?"
                             " ORDER BY next_at,id LIMIT 1",
                             (origin, topic, topic, now, now)).fetchone()
            if row is None:
                db.commit()
                return None
            db.execute("UPDATE outbox SET lease=?,lease_until=?,attempts=attempts+1 WHERE id=?",
                       (token, now + _LEASE_SECONDS, row["id"]))
            db.commit()
        return row, token

    def _finish(self, row, token, permanent):
        attempt = row["attempts"] + 1
        delay = min(300, self.retry_seconds * (2 ** min(attempt - 1, 10)))
        delay = max(1, delay - secrets.randbelow(max(1, delay // 4 + 1)))
        state = "failed" if permanent else ("exhausted" if attempt >= self.max_attempts else "pending")
        with closing(self._connect()) as db:
            db.execute("UPDATE outbox SET state=?,next_at=?,lease=NULL,lease_until=0 WHERE id=?"
                       " AND lease=? AND state='pending'",
                       (state, int(time.time()) + delay, row["id"], token))

    def dispatch_due(self, transport, sender_descriptor, *, limit=20, topic=None):
        verify_descriptor(sender_descriptor, self.owner)
        if topic is not None:
            transport._url(topic)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid dispatch limit")
        outcomes = []
        for _ in range(limit):
            claim = self._claim(transport.origin, topic)
            if claim is None:
                break
            row, token = claim
            permanent = False
            try:
                transport.publish(row["topic"], json.loads(row["envelope"]), sender_descriptor)
                outcome = "published"
            except urllib.error.HTTPError as exc:
                permanent = 400 <= exc.code < 500 and exc.code not in (408, 429)
                outcome = "failed" if permanent else "retry"
            except (OSError, urllib.error.URLError):
                outcome = "retry"
            except (ValueError, TypeError, KeyError):
                permanent, outcome = True, "failed"
            self._finish(row, token, permanent)
            outcomes.append({"id": row["id"], "outcome": outcome})
        return outcomes

    def acknowledge(self, envelope, recipient_descriptor, owner_identity, box_key):
        if owner_identity.peer_id != self.owner:
            raise ValueError("outbox owner mismatch")
        text = open_envelope(envelope, recipient_descriptor, owner_identity, box_key)
        ack = json.loads(text)
        if (not isinstance(ack, dict) or set(ack) != {"type", "in_reply_to", "status"}
                or ack["type"] != "latch.ack.v1" or ack["status"] != "received"
                or not isinstance(ack["in_reply_to"], str)):
            raise ValueError("invalid acknowledgement")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT recipient,state,expires FROM outbox WHERE id=?",
                             (ack["in_reply_to"],)).fetchone()
            if row is None or row["recipient"] != envelope["sender"]:
                raise ValueError("acknowledgement does not match recipient")
            if row["state"] == "acked":
                db.commit()
                return False
            if row["expires"] <= int(time.time()) or row["state"] not in ("pending", "exhausted"):
                raise ValueError("message is no longer awaiting acknowledgement")
            db.execute("UPDATE outbox SET state='acked',envelope=NULL,lease=NULL,lease_until=0 WHERE id=?",
                       (ack["in_reply_to"],))
            db.commit()
        return True

    def status(self, message_id):
        with closing(self._connect()) as db:
            row = db.execute("SELECT id,state,attempts,next_at,expires FROM outbox WHERE id=?",
                             (message_id,)).fetchone()
        return dict(row) if row else None

    def resume(self, message_id):
        """Explicitly retry an exhausted or failed message that has not expired."""
        with closing(self._connect()) as db:
            cursor = db.execute("UPDATE outbox SET state='pending',attempts=0,next_at=?,lease=NULL,lease_until=0"
                                " WHERE id=? AND state IN ('exhausted','failed') AND expires>?",
                                (int(time.time()), message_id, int(time.time())))
            return cursor.rowcount == 1

    def prune(self, *, retain_seconds=604800):
        """Remove old terminal records after their envelope's expiry."""
        if type(retain_seconds) is not int or retain_seconds < 0:
            raise ValueError("invalid retention")
        with closing(self._connect()) as db:
            cursor = db.execute("DELETE FROM outbox WHERE state IN ('acked','expired','failed','exhausted')"
                                " AND expires<?", (int(time.time()) - retain_seconds,))
            return cursor.rowcount


class NtfyReceiptStore:
    """Persist signed ACKs so a receiver can answer a retried request again."""

    def __init__(self, path, owner_peer_id):
        if not isinstance(owner_peer_id, str) or not _PEER.fullmatch(owner_peer_id):
            raise ValueError("invalid owner")
        self.path, self.owner = str(path), owner_peer_id
        _private_database(self.path)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS owner (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                                                  peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS receipts (
                    sender TEXT, id TEXT, digest TEXT NOT NULL, ack TEXT NOT NULL,
                    expires INTEGER NOT NULL, PRIMARY KEY(sender,id));
            """)
            db.execute("INSERT OR IGNORE INTO owner VALUES (1,?)", (self.owner,))
            if db.execute("SELECT peer FROM owner WHERE singleton=1").fetchone()[0] != self.owner:
                raise ValueError("receipt store owner mismatch")
            db.commit()

    def _request_digest(self, request, sender_descriptor):
        verify_envelope(request, sender_descriptor)
        if request["recipient"] != self.owner:
            raise ValueError("wrong request recipient")
        return hashlib.sha256(canonical(request)).hexdigest()

    def ack_for(self, request, sender_descriptor):
        """Return a previously recorded ACK, or None if processing has not been recorded."""
        digest = self._request_digest(request, sender_descriptor)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            row = db.execute("SELECT digest,ack FROM receipts WHERE sender=? AND id=?",
                             (request["sender"], request["id"])).fetchone()
        if row is None:
            return None
        if row[0] != digest:
            raise ValueError("conflicting request ID")
        return json.loads(row[1])

    def record_processed(self, request, sender_descriptor, identity, box_key):
        """Call after application processing succeeds. Returns the cached signed ACK."""
        if identity.peer_id != self.owner:
            raise ValueError("receipt store owner mismatch")
        digest = self._request_digest(request, sender_descriptor)
        open_envelope(request, sender_descriptor, identity, box_key)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT digest,ack FROM receipts WHERE sender=? AND id=?",
                             (request["sender"], request["id"])).fetchone()
            if row:
                if row[0] != digest:
                    raise ValueError("conflicting request ID")
                db.commit()
                return json.loads(row[1])
            db.execute("DELETE FROM receipts WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] >= 100000:
                raise ValueError("receipt store capacity exceeded")
            text = canonical({"type": "latch.ack.v1", "in_reply_to": request["id"],
                              "status": "received"}).decode("ascii")
            ack = seal(identity, sender_descriptor, request["sender"], text)
            db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                       (request["sender"], request["id"], digest, canonical(ack).decode("ascii"),
                        request["expires"]))
            db.commit()
            return ack
