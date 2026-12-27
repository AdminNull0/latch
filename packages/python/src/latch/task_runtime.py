"""Durable, permission-scoped A2A tasks over ntfy and SQLite."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
import urllib.error
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .ntfy_worker import TransactionalInbox
from .secure_mail import (_private_database, canonical, descriptor, open_envelope, seal,
                          verify_descriptor)
from .tasks import _id, prepare_task, read_task, prepare_result, read_result


class TaskFailure(Exception):
    """An expected business failure with a public, non-sensitive code."""

    def __init__(self, code):
        if code not in ("invalid_arguments", "not_found", "conflict"):
            raise ValueError("invalid failure code")
        self.code = code


def _digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _result_cipher(box_key, owner):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(owner),
               info=b"latch-local-task-result-v1").derive(box_key.private_bytes_raw())
    return AESGCM(key)


def read_task_status(path, task_id, identity, box_key):
    """Read an existing task store without creating or modifying it."""
    _id(task_id)
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        owner = db.execute("SELECT peer FROM latch_task_owner WHERE singleton=1").fetchone()
        if owner is None or owner["peer"] != identity.peer_id:
            raise ValueError("task store owner mismatch")
        row = db.execute("SELECT state,result,expires FROM latch_task_jobs WHERE id=?", (task_id,)).fetchone()
    if row is None:
        return None
    state = row["state"]
    if state == "pending" and row["expires"] <= int(time.time()):
        state = "expired"
    result = None
    if row["result"] is not None:
        blob = row["result"]
        plain = _result_cipher(box_key, identity.peer_id).decrypt(blob[:12], blob[12:], task_id.encode("ascii"))
        result = json.loads(plain)
    return {"task_id": task_id, "state": state, "result": result}


class TaskStore:
    """Private SQLite state. Application tables may share this database."""

    def __init__(self, path, owner):
        if not isinstance(owner, str) or len(owner) != 64 or any(c not in "0123456789abcdef" for c in owner):
            raise ValueError("invalid owner")
        self.path, self.owner = str(path), owner
        _private_database(self.path)
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS latch_task_owner (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS latch_task_jobs (
                    id TEXT PRIMARY KEY, peer TEXT NOT NULL, request TEXT NOT NULL,
                    state TEXT NOT NULL, result_id TEXT, result_digest TEXT, result BLOB, receipt TEXT,
                    expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS latch_task_runs (
                    sender TEXT, id TEXT, digest TEXT NOT NULL, result_id TEXT NOT NULL,
                    expires INTEGER NOT NULL, PRIMARY KEY(sender,id));
                CREATE TABLE IF NOT EXISTS latch_task_wire (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, task TEXT NOT NULL, peer TEXT NOT NULL,
                    origin TEXT NOT NULL, topic TEXT NOT NULL, envelope TEXT NOT NULL,
                    expires INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    next_at INTEGER NOT NULL, lease TEXT, lease_until INTEGER NOT NULL DEFAULT 0);
                CREATE INDEX IF NOT EXISTS latch_task_due ON latch_task_wire(origin,topic,state,next_at);
                CREATE TABLE IF NOT EXISTS latch_task_seen (
                    id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO latch_task_owner VALUES (1,?)", (owner,))
            if db.execute("SELECT peer FROM latch_task_owner WHERE singleton=1").fetchone()[0] != owner:
                raise ValueError("task store owner mismatch")
            db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def queue(db, transport, topic, envelope, kind, task, peer, deadline):
        transport._url(topic)
        if len(canonical(envelope)) > 4096:
            raise ValueError("envelope exceeds ntfy limit")
        existing = db.execute("SELECT envelope,origin,topic FROM latch_task_wire WHERE id=?",
                              (envelope["id"],)).fetchone()
        encoded = canonical(envelope).decode("ascii")
        if existing:
            if (existing["envelope"], existing["origin"], existing["topic"]) != (encoded, transport.origin, topic):
                raise ValueError("conflicting wire ID")
            return
        if db.execute("SELECT COUNT(*) FROM latch_task_wire").fetchone()[0] >= 100000:
            raise ValueError("task queue capacity exceeded")
        db.execute("INSERT INTO latch_task_wire(id,kind,task,peer,origin,topic,envelope,expires,state,next_at)"
                   " VALUES (?,?,?,?,?,?,?,?,'pending',?)",
                   (envelope["id"], kind, task, peer, transport.origin, topic, encoded,
                    min(deadline, envelope["expires"]), int(time.time())))

    def status(self, task_id, identity, box_key):
        if identity.peer_id != self.owner:
            raise ValueError("task store owner mismatch")
        return read_task_status(self.path, task_id, identity, box_key)

    def resume(self, envelope_id):
        with closing(self.connect()) as db:
            return db.execute("UPDATE latch_task_wire SET state='pending',attempts=0,next_at=?,"
                              "lease=NULL,lease_until=0 WHERE id=? AND state='exhausted' AND expires>?",
                              (int(time.time()), envelope_id, int(time.time()))).rowcount == 1

    def deliveries(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute(
                "SELECT id,kind,task,state,attempts,expires FROM latch_task_wire ORDER BY next_at")]

    def prune(self, *, retention=604800):
        if type(retention) is not int or retention < 0:
            raise ValueError("invalid retention")
        cutoff = int(time.time()) - retention
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            for table in ("latch_task_jobs", "latch_task_runs", "latch_task_wire", "latch_task_seen"):
                db.execute(f"DELETE FROM {table} WHERE expires<?", (cutoff,))
            db.commit()


class TaskRuntime:
    """One bidirectional topic. All handlers are trusted local code."""

    def __init__(self, store, transport, topic, identity, box_key, trusted, grants, handlers,
                 *, max_attempts=20, retry_seconds=5):
        if store.owner != identity.peer_id:
            raise ValueError("task store owner mismatch")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 100:
            raise ValueError("invalid attempt limit")
        if type(retry_seconds) is not int or not 1 <= retry_seconds <= 300:
            raise ValueError("invalid retry interval")
        transport._url(topic)
        for peer, desc in trusted.items():
            verify_descriptor(desc, peer)
        self.store, self.transport, self.topic = store, transport, topic
        self.identity, self.box = identity, box_key
        self.own = descriptor(identity, box_key)
        self.trusted = dict(trusted)
        self.grants = {peer: frozenset(actions) for peer, actions in grants.items()}
        self.handlers = dict(handlers)
        self.max_attempts, self.retry_seconds = max_attempts, retry_seconds

    def submit(self, peer, action, arguments):
        target = self.trusted.get(peer)
        if target is None:
            raise PermissionError("unknown peer")
        envelope = prepare_task(self.identity, target, peer, action, arguments)
        with closing(self.store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM latch_task_jobs").fetchone()[0] >= 100000:
                raise ValueError("task store capacity exceeded")
            db.execute("INSERT INTO latch_task_jobs(id,peer,request,state,expires) VALUES (?,?,?,'pending',?)",
                       (envelope["id"], peer, canonical(envelope).decode("ascii"), envelope["expires"]))
            self.store.queue(db, self.transport, self.topic, envelope, "request", envelope["id"], peer,
                             envelope["expires"])
            db.commit()
        return envelope["id"]

    def _accept(self, event_id, envelope):
        peer = envelope["sender"]
        desc = self.trusted[peer]
        plaintext = open_envelope(envelope, desc, self.identity, self.box)
        payload = json.loads(plaintext)
        if not isinstance(payload, dict):
            raise ValueError("invalid task message")
        event = _digest([self.transport.origin, self.topic, event_id, envelope])
        with closing(self.store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM latch_task_seen WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT 1 FROM latch_task_seen WHERE id=?", (event,)).fetchone():
                db.commit()
                return "seen"
            if db.execute("SELECT COUNT(*) FROM latch_task_seen").fetchone()[0] >= 100000:
                raise ValueError("event store capacity exceeded")
            kind = payload.get("type")
            if kind == "latch.task.v1":
                task = read_task(envelope, desc, self.identity, self.box)
                action = task["action"]
                if action not in self.grants.get(peer, ()) or action not in self.handlers:
                    raise PermissionError("action denied")
                run = db.execute("SELECT digest FROM latch_task_runs WHERE sender=? AND id=?",
                                 (peer, envelope["id"])).fetchone()
                if run:
                    if run["digest"] != _digest(envelope):
                        raise ValueError("conflicting task ID")
                    outcome = "duplicate"
                else:
                    if db.execute("SELECT COUNT(*) FROM latch_task_runs").fetchone()[0] >= 100000:
                        raise ValueError("task store capacity exceeded")
                    db.execute("SAVEPOINT application")
                    try:
                        db.set_authorizer(TransactionalInbox._application_sql)
                        try:
                            result = self.handlers[action](db, task["arguments"])
                        finally:
                            db.set_authorizer(None)
                        status = "completed"
                    except TaskFailure as exc:
                        db.execute("ROLLBACK TO application")
                        status, result = "failed", {"code": exc.code}
                    db.execute("RELEASE application")
                    response = prepare_result(self.identity, desc, envelope["id"], status=status, result=result)
                    self.store.queue(db, self.transport, self.topic, response, "result", envelope["id"], peer,
                                     envelope["expires"])
                    db.execute("INSERT INTO latch_task_runs VALUES (?,?,?,?,?)",
                               (peer, envelope["id"], _digest(envelope), response["id"], envelope["expires"]))
                    outcome = "executed"
            elif kind == "latch.task.result.v1":
                task_id = payload.get("task_id")
                if not isinstance(task_id, str):
                    raise ValueError("invalid task ID")
                job = db.execute("SELECT * FROM latch_task_jobs WHERE id=? AND peer=?", (task_id, peer)).fetchone()
                if job is None:
                    raise PermissionError("unknown task")
                result = read_result(envelope, desc, self.identity, self.box, json.loads(job["request"]))
                digest = _digest(envelope)
                if job["result_id"]:
                    if job["result_id"] != envelope["id"] or job["result_digest"] != digest:
                        raise ValueError("conflicting task result")
                    receipt = json.loads(job["receipt"])
                    db.execute("UPDATE latch_task_wire SET state='pending',attempts=0,next_at=?,lease=NULL,"
                               "lease_until=0 WHERE id=? AND state='sent' AND expires>?",
                               (int(time.time()), receipt["id"], int(time.time())))
                    outcome = "duplicate"
                else:
                    nonce = secrets.token_bytes(12)
                    ciphertext = _result_cipher(self.box, self.store.owner).encrypt(
                        nonce, canonical(result), task_id.encode("ascii"))
                    receipt_text = canonical({"type": "latch.task.receipt.v1", "task_id": task_id,
                                              "result_id": envelope["id"]}).decode("ascii")
                    receipt = seal(self.identity, desc, peer, receipt_text)
                    self.store.queue(db, self.transport, self.topic, receipt, "receipt", task_id, peer,
                                     job["expires"])
                    db.execute("UPDATE latch_task_jobs SET state=?,result_id=?,result_digest=?,result=?,receipt=?"
                               " WHERE id=?", (result["status"], envelope["id"], digest, nonce + ciphertext,
                                                canonical(receipt).decode("ascii"), task_id))
                    db.execute("UPDATE latch_task_wire SET state='done',lease=NULL WHERE id=?", (task_id,))
                    outcome = "result"
            elif kind == "latch.task.receipt.v1":
                if set(payload) != {"type", "task_id", "result_id"} or not isinstance(payload["task_id"], str):
                    raise ValueError("invalid receipt")
                run = db.execute("SELECT result_id FROM latch_task_runs WHERE sender=? AND id=?",
                                 (peer, payload["task_id"])).fetchone()
                if run is None or run["result_id"] != payload["result_id"]:
                    raise PermissionError("unknown result")
                db.execute("UPDATE latch_task_wire SET state='done',lease=NULL WHERE id=?", (run["result_id"],))
                outcome = "receipt"
            else:
                raise ValueError("unknown message type")
            db.execute("INSERT INTO latch_task_seen VALUES (?,?)", (event, envelope["expires"]))
            db.commit()
            return outcome

    def dispatch(self, *, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid dispatch limit")
        stats = {"published": 0, "retry": 0, "exhausted": 0}
        for _ in range(limit):
            now, token = int(time.time()), secrets.token_hex(16)
            with closing(self.store.connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE latch_task_wire SET state='expired',lease=NULL WHERE origin=? AND topic=?"
                           " AND state IN ('pending','exhausted') AND expires<=?",
                           (self.transport.origin, self.topic, now))
                db.execute("UPDATE latch_task_wire SET state='exhausted',lease=NULL WHERE origin=? AND topic=?"
                           " AND state='pending' AND attempts>=? AND lease_until<=?",
                           (self.transport.origin, self.topic, self.max_attempts, now))
                row = db.execute("SELECT * FROM latch_task_wire WHERE origin=? AND topic=? AND state='pending'"
                                 " AND next_at<=? AND lease_until<=? ORDER BY next_at,id LIMIT 1",
                                 (self.transport.origin, self.topic, now, now)).fetchone()
                if row is None:
                    db.commit()
                    break
                db.execute("UPDATE latch_task_wire SET attempts=attempts+1,lease=?,lease_until=? WHERE id=?",
                           (token, now + 30, row["id"]))
                db.commit()
            permanent = False
            try:
                self.transport.publish(self.topic, json.loads(row["envelope"]), self.own)
                published = True
            except urllib.error.HTTPError as exc:
                published = False
                permanent = 400 <= exc.code < 500 and exc.code not in (408, 429)
            except (OSError, urllib.error.URLError):
                published = False
            except (ValueError, KeyError, TypeError):
                published, permanent = False, True
            attempt = row["attempts"] + 1
            if published and row["kind"] == "receipt":
                state = "sent"
            elif permanent or attempt >= self.max_attempts:
                state = "exhausted"
            else:
                state = "pending"
            delay = min(300, self.retry_seconds * (2 ** min(attempt - 1, 10)))
            delay = max(1, delay - secrets.randbelow(max(1, delay // 4 + 1)))
            with closing(self.store.connect()) as db:
                # A result or receipt may have arrived while this publish was in flight.
                db.execute("UPDATE latch_task_wire SET state=?,next_at=?,lease=NULL,lease_until=0"
                           " WHERE id=? AND lease=? AND state='pending'",
                           (state, int(time.time()) + delay, row["id"], token))
            if published:
                stats["published"] += 1
            elif state == "exhausted":
                stats["exhausted"] += 1
            else:
                stats["retry"] += 1
        return stats

    def tick(self):
        stats = {"executed": 0, "duplicate": 0, "result": 0, "receipt": 0, "seen": 0, "rejected": 0}
        for event_id, envelope in self.transport.read_events(self.topic, self.identity.peer_id, self.trusted):
            try:
                outcome = self._accept(event_id, envelope)
                stats[outcome] += 1
            except Exception:
                # Invalid input or a failed handler never commits a result or an application effect.
                stats["rejected"] += 1
        stats["dispatch"] = self.dispatch()
        return stats

    def run(self, stop_event, *, interval=5):
        if not isinstance(interval, (int, float)) or not 0.1 <= interval <= 300:
            raise ValueError("invalid polling interval")
        while not stop_event.is_set():
            try:
                self.last_stats = self.tick()
                self.last_error = None
            except (OSError, ValueError, sqlite3.Error) as exc:
                self.last_error = type(exc).__name__
            stop_event.wait(interval)
