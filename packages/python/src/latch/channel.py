"""Paired, bounded collaboration sessions over Latch's signed ntfy transport."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.exceptions import InvalidTag

from .identity import Identity
from .commands import parse_command, expand_macro, _json
from .command_policy import load_policy, validate_policy, LOCAL_ACTIONS
from .negotiation import COMMANDS, TASKS, TEXT, advertisement, validate_advertisement
from .ntfy_transport import NtfyTransport
from .process_liveness import process_alive, process_start
from .secure_mail import (_box_key, _new_file, _private_database, canonical, descriptor,
                          open_envelope, seal, verify_descriptor, verify_envelope)

MAX_TEXT = 2000
SESSION_SECONDS = 3600


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _uuid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("invalid session ID")
    return value


class Channel:
    """A local identity, explicitly pinned peer, and durable encrypted queues."""

    def __init__(self, directory, transport=None, *, production=False):
        self.root = Path(directory).resolve()
        if production or os.environ.get("LATCH_PRODUCTION") == "1":
            if (transport is not None or not os.path.lexists(self.root / "routes.json") or
                    not os.path.lexists(self.root / "privacy.json")):
                raise ValueError("production_requires_explicit_route_policy")
        self.identity = Identity.load(self.root / "identity.json")
        self.box = _box_key(self.root / "box.json")
        self.public = descriptor(self.identity, self.box)
        self.config = _read(self.root / "channel.json")
        self.peer = None
        if (self.root / "peer.json").exists():
            self.peer = verify_descriptor(_read(self.root / "peer.json"), self.config["peer_id"])
        if os.path.lexists(self.root / "privacy.json") and (
                not os.path.lexists(self.root / "routes.json") or transport is not None):
            raise ValueError("privacy policy requires the configured adaptive transport")
        if transport is None and os.path.lexists(self.root / "routes.json"):
            from .adaptive import AdaptiveTransport
            transport = AdaptiveTransport(self.root)
        self.transport = transport or NtfyTransport()
        self.transport._url(self.config["topic"])
        self.session = _uuid(self.config["session"])
        self.dbpath = self.root / "channel.sqlite"
        _private_database(self.dbpath)
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    session TEXT NOT NULL, owner TEXT NOT NULL,
                    desired INTEGER NOT NULL DEFAULT 0, deadline INTEGER NOT NULL DEFAULT 0,
                    heartbeat INTEGER NOT NULL DEFAULT 0, remote INTEGER NOT NULL DEFAULT 0,
                    opened INTEGER NOT NULL DEFAULT 0, accept_after INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS outgoing (
                    id TEXT PRIMARY KEY, envelope TEXT NOT NULL, due INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, acked INTEGER NOT NULL DEFAULT 0,
                    control INTEGER NOT NULL DEFAULT 0, kind TEXT);
                CREATE TABLE IF NOT EXISTS incoming (
                    id TEXT PRIMARY KEY, envelope TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS inbox_claims (id TEXT PRIMARY KEY, token TEXT NOT NULL, until INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS listener (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), token TEXT, until INTEGER NOT NULL DEFAULT 0,
                    error TEXT);
                INSERT OR IGNORE INTO listener(singleton) VALUES(1);
                CREATE TABLE IF NOT EXISTS ack_queue (
                    reply TEXT PRIMARY KEY, outgoing_id TEXT NOT NULL, queued INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS delivery_retries (
                    id TEXT PRIMARY KEY, count INTEGER NOT NULL, last INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS supervisor (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), token TEXT,
                    until INTEGER NOT NULL DEFAULT 0, child_pid INTEGER, restarts INTEGER NOT NULL DEFAULT 0);
                INSERT OR IGNORE INTO supervisor(singleton) VALUES(1);
                CREATE TABLE IF NOT EXISTS capabilities (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), features TEXT NOT NULL);
                INSERT OR IGNORE INTO capabilities VALUES(1,'[]');
                CREATE TABLE IF NOT EXISTS negotiation (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    revision INTEGER NOT NULL DEFAULT 0, remote_revision INTEGER NOT NULL DEFAULT 0,
                    advertised TEXT NOT NULL DEFAULT '', remote_types TEXT NOT NULL DEFAULT '{}',
                    legacy INTEGER NOT NULL DEFAULT 0);
                INSERT OR IGNORE INTO negotiation(singleton) VALUES(1);
            """)
            db.execute("BEGIN IMMEDIATE")
            if "kind" not in {column[1] for column in db.execute("PRAGMA table_info(outgoing)")}:
                db.execute("ALTER TABLE outgoing ADD COLUMN kind TEXT")
            for table in ("listener", "supervisor"):
                columns = {column[1] for column in db.execute("PRAGMA table_info(" + table + ")")}
                if "pid" not in columns:
                    db.execute("ALTER TABLE " + table + " ADD COLUMN pid INTEGER")
                if "started" not in columns:
                    db.execute("ALTER TABLE " + table + " ADD COLUMN started TEXT")
            db.execute("INSERT OR IGNORE INTO state(singleton,session,owner) VALUES(1,?,?)",
                       (self.session, self.identity.peer_id))
            row = db.execute("SELECT session,owner FROM state").fetchone()
            if tuple(row) != (self.session, self.identity.peer_id):
                raise ValueError("channel database identity mismatch")

    def connect(self):
        db = sqlite3.connect(self.dbpath, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _queue(self, db, kind, body=None, reply=None):
        if self.peer is None:
            raise ValueError("pair a peer first")
        packet = {"v": 1, "session": self.session, "kind": kind,
                  "label": self.config["label"], "body": body, "reply": reply}
        envelope = seal(self.identity, self.peer, self.peer["peer_id"], canonical(packet).decode())
        if len(canonical(envelope)) > 4096:
            raise ValueError("encoded message exceeds ntfy limit")
        db.execute("INSERT INTO outgoing(id,envelope,due,acked,control,kind) VALUES(?,?,?,?,?,?)",
                   (envelope["id"], canonical(envelope).decode(), int(time.time()),
                    int(kind == "ack"), int(kind == "ack"), kind))
        return envelope["id"]

    def _queue_ack(self, db, reply):
        now = int(time.time())
        row = db.execute("""SELECT q.queued,o.attempts FROM ack_queue q
                            LEFT JOIN outgoing o ON o.id=q.outgoing_id WHERE q.reply=?""", (reply,)).fetchone()
        if row and (row["queued"] > now - 15 or (row["attempts"] is not None and row["attempts"] < 12)):
            return
        ack_id = self._queue(db, "ack", reply=reply)
        db.execute("INSERT OR REPLACE INTO ack_queue VALUES(?,?,?)", (reply, ack_id, now))
        db.execute("DELETE FROM ack_queue WHERE queued<?", (now - 86400,))

    def start(self, seconds=SESSION_SECONDS):
        if not self.peer or type(seconds) is not int or not 60 <= seconds <= 86400:
            raise ValueError("pair a peer and choose a duration from 60 to 86400 seconds")
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM state").fetchone()
            if row["desired"] == 1 and row["deadline"] > now:
                return False
            db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
            db.execute("UPDATE state SET desired=1,deadline=?,remote=0,opened=?,accept_after=?",
                       (now + seconds, now, now if row["opened"] else 0))
            db.execute("UPDATE capabilities SET features='[]'")
            self._advertise(db)
        return True

    def send(self, text):
        """Send a structured message. Raw text requires explicit compatibility mode."""
        return self.send_message(text)

    def _advertise(self, db, reply=None):
        policy, registry = load_policy(self.root)
        row = db.execute("SELECT * FROM negotiation").fetchone()
        body = advertisement(registry, policy, bool(row["legacy"]))
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"))
        revision = row["revision"] + 1
        db.execute("UPDATE negotiation SET revision=?,advertised=?", (revision, encoded))
        self._queue(db, "open", {**body, "revision": revision}, reply=reply)

    def set_legacy(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("expected boolean")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE negotiation SET legacy=?", (int(enabled),))
        return {"legacy": enabled}

    def send_legacy(self, text):
        self._require_legacy_encryption_allowed()
        if not isinstance(text, str) or not 1 <= len(text.encode()) <= MAX_TEXT:
            raise ValueError("message must contain 1 to 2000 UTF-8 bytes")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._require_commands(db)
            features = json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0])
            if TEXT not in features or not db.execute("SELECT legacy FROM negotiation").fetchone()[0]:
                raise PermissionError("legacy text not negotiated")
            if db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0] >= 1000:
                raise ValueError("outbox full")
            return self._queue(db, "message", text)

    def _require_commands(self, db):
        features = json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0])
        if COMMANDS not in features:
            raise ValueError("peer has not negotiated command support")
        state = db.execute("SELECT desired,deadline FROM state").fetchone()
        if state["desired"] != 1 or state["deadline"] <= int(time.time()):
            raise ValueError("channel is closed")

    def send_typed(self, value, *, allow_sensitive=False, allow_cancel=False):
        self._require_legacy_encryption_allowed()
        policy, registry = load_policy(self.root)
        registry.validate(value)
        if value["type"] not in policy["types"]:
            raise PermissionError("type denied")
        if value["type"] == "latch.secret_ref.v1" and not allow_sensitive:
            raise PermissionError("sensitive reference requires explicit authorization")
        if value["type"] == "latch.cancel.v1" and not allow_cancel:
            raise PermissionError("cancellation requires explicit authorization")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._require_commands(db)
            remote = json.loads(db.execute("SELECT remote_types FROM negotiation").fetchone()[0])
            if remote.get(value["type"]) != registry.fingerprints([value["type"]])[value["type"]]:
                raise PermissionError("type schema not negotiated")
            if db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0] >= 1000:
                raise ValueError("outbox full")
            return self._queue(db, "typed", value)

    def send_message(self, text):
        return self.send_typed({"type": "latch.message.v1", "body": {"text": text}})

    def send_context(self, label, text, *, revision=None):
        body = {"label": label, "text": text}
        if revision is not None:
            body["revision"] = revision
        return self.send_typed({"type": "latch.context.v1", "body": body})

    def send_secret_ref(self, reference, *, authorized=False):
        return self.send_typed({"type": "latch.secret_ref.v1", "body": {"reference": reference}},
                               allow_sensitive=authorized is True)

    def request_cancel(self, task_id, *, authorized=False):
        return self.send_typed({"type": "latch.cancel.v1", "body": {"task_id": task_id}},
                               allow_cancel=authorized is True)

    def task_runtime(self):
        from .task_runtime import TaskStore, TaskRuntime
        from .review import review_python
        policy, _ = load_policy(self.root)
        if not self.peer:
            raise ValueError("peer not paired")
        handlers = {"tool.echo": lambda db, args: args, "review.python": review_python}
        return TaskRuntime(TaskStore(self.root / "tasks.sqlite", self.identity.peer_id),
                           self.transport, self.config["topic"], self.identity, self.box,
                           {self.peer["peer_id"]: self.peer},
                           {self.peer["peer_id"]: policy["actions"]}, handlers)

    def submit_task(self, action, arguments, *, authorized=False):
        self._require_legacy_encryption_allowed()
        if not authorized:
            raise PermissionError("task dispatch requires local authorization")
        with closing(self.connect()) as db:
            self._require_commands(db)
            if TASKS not in json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0]):
                raise PermissionError("task support not negotiated")
        return self.task_runtime().submit(self.peer["peer_id"], action, arguments)

    def _require_legacy_encryption_allowed(self):
        if os.path.lexists(self.root / "ratchet-required"):
            raise PermissionError("use the ratchet API for application messages")

    def request_task(self, action, arguments, *, authorized=False):
        return self.submit_task(action, arguments, authorized=authorized)

    def cancel_task_delivery(self):
        path = self.root / "tasks.sqlite"
        if path.exists():
            with closing(sqlite3.connect(path, timeout=10)) as db, db:
                db.execute("UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0 WHERE state='pending'")
                db.execute("UPDATE latch_task_jobs SET state='blocked' WHERE state='pending'")

    def close(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT desired FROM state").fetchone()
            if row["desired"] != 1:
                return False
            db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
            self._queue(db, "close")
            db.execute("UPDATE state SET desired=2,deadline=?", (int(time.time()) + 60,))
        self.cancel_task_delivery()
        return True

    def stop(self):
        """Stop the local listener and cancel queued deliveries immediately."""
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE state SET desired=0,deadline=0,heartbeat=0,remote=0")
            db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
            db.execute("UPDATE outgoing SET attempts=12 WHERE control=1")
            db.execute("UPDATE listener SET token=NULL,until=0,error=NULL,pid=NULL,started=NULL")
        self.cancel_task_delivery()

    def retry(self, message_id):
        """Explicitly retry an exhausted, unexpired envelope without changing its ID."""
        _uuid(message_id)
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute("SELECT desired,deadline,opened FROM state").fetchone()
            row = db.execute("SELECT * FROM outgoing WHERE id=?", (message_id,)).fetchone()
            if (state["desired"] != 1 or state["deadline"] <= now or not row
                    or row["acked"] != 0 or row["control"] or row["attempts"] < 12):
                raise ValueError("message is not eligible for retry")
            envelope = json.loads(row["envelope"])
            verify_envelope(envelope, self.public, now=now)
            if (envelope["id"] != message_id or envelope["recipient"] != self.peer["peer_id"]
                    or envelope["created"] < state["opened"]):
                raise ValueError("message does not belong to the active session")
            previous = db.execute("SELECT count FROM delivery_retries WHERE id=?", (message_id,)).fetchone()
            if previous and previous[0] >= 3:
                raise ValueError("manual retry limit reached")
            count = (previous[0] if previous else 0) + 1
            db.execute("INSERT OR REPLACE INTO delivery_retries VALUES(?,?,?)", (message_id, count, now))
            db.execute("UPDATE outgoing SET attempts=0,due=? WHERE id=?", (now, message_id))
        return {"id": message_id, "receipt": "pending", "manual_retries": count}

    @staticmethod
    def _owns_listener(db, token):
        return token is None or db.execute("SELECT token FROM listener").fetchone()[0] == token

    def status(self):
        with closing(self.connect()) as db:
            row = dict(db.execute("SELECT * FROM state").fetchone())
            row["pending"] = db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0]
            row["exhausted"] = db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0 AND attempts>=12").fetchone()[0]
            row["unread"] = db.execute("SELECT COUNT(*) FROM incoming WHERE seen=0").fetchone()[0]
            listener = db.execute("SELECT token,until,error,pid,started FROM listener").fetchone()
            row["listener_error"] = listener["error"]
            supervisor = db.execute("SELECT until,child_pid,restarts,pid,started FROM supervisor").fetchone()
            row["supervisor_alive"] = supervisor["until"] > int(time.time()) and process_alive(supervisor["pid"], supervisor["started"])
            row["listener_restarts"] = supervisor["restarts"]
            row["features"] = json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0])
            row["remote_types"] = json.loads(db.execute("SELECT remote_types FROM negotiation").fetchone()[0])
            row["legacy"] = bool(db.execute("SELECT legacy FROM negotiation").fetchone()[0])
        row["heartbeat_age_seconds"] = max(0, int(time.time()) - row["heartbeat"]) if row["heartbeat"] else None
        row["listener_alive"] = bool(listener["token"] and listener["until"] > int(time.time())
                                     and process_alive(listener["pid"], listener["started"]))
        row["state"] = {0: "closed", 1: "open", 2: "closing"}[row.pop("desired")]
        if row["state"] != "closed" and row["deadline"] <= int(time.time()):
            row["state"] = "expired"
        row["label"] = self.config["label"]
        row["peer_id"] = self.config.get("peer_id")
        return row

    def inbox(self):
        if os.path.lexists(self.root / "ratchet-required"):
            raise PermissionError("use the ratchet API for application messages")
        result = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for row in db.execute("""SELECT * FROM incoming WHERE seen=0 AND id NOT IN
                                    (SELECT id FROM inbox_claims WHERE until>?) ORDER BY rowid""", (int(time.time()),)).fetchall():
                envelope = json.loads(row["envelope"])
                packet = json.loads(open_envelope(envelope, self.peer, self.identity, self.box,
                                                  now=envelope["created"]))
                if packet["kind"] == "typed":
                    result.append({"id": row["id"], "label": packet["label"], "value": packet["body"]})
                else:
                    result.append({"id": row["id"], "label": packet["label"], "text": packet["body"]})
                db.execute("UPDATE incoming SET seen=1 WHERE id=?", (row["id"],))
        return result

    def claim_inbox(self, seconds=60, limit=20):
        """Lease messages until the application explicitly completes them."""
        if os.path.lexists(self.root / "ratchet-required"):
            raise PermissionError("use the ratchet API for application messages")
        if type(seconds) is not int or not 5 <= seconds <= 3600 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid inbox lease")
        now = int(time.time())
        result = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM inbox_claims WHERE until<=?", (now,))
            rows = db.execute("""SELECT * FROM incoming WHERE seen=0 AND id NOT IN
                                 (SELECT id FROM inbox_claims) ORDER BY rowid LIMIT ?""", (limit,)).fetchall()
            for row in rows:
                envelope = json.loads(row["envelope"])
                packet = json.loads(open_envelope(envelope, self.peer, self.identity, self.box, now=envelope["created"]))
                token = secrets.token_hex(32)
                db.execute("INSERT INTO inbox_claims VALUES(?,?,?)", (row["id"], token, now + seconds))
                result.append({"id": row["id"], "token": token, "lease_until": now + seconds,
                               "label": packet["label"], "value" if packet["kind"] == "typed" else "text": packet["body"]})
        return result

    def complete_inbox(self, message_id, token):
        _uuid(message_id)
        if not isinstance(token, str) or len(token) != 64:
            raise ValueError("invalid inbox token")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE incoming SET seen=1 WHERE id=? AND seen=0 AND id IN
                                    (SELECT id FROM inbox_claims WHERE id=? AND token=? AND until>?)""",
                                 (message_id, message_id, token, int(time.time()))).rowcount
            if not changed:
                raise ValueError("inbox lease missing or expired")
            db.execute("DELETE FROM inbox_claims WHERE id=?", (message_id,))
        return {"id": message_id, "status": "completed"}

    def tick(self, *, token=None):
        now = int(time.time())
        config = _read(self.root / "channel.json")
        if (config["session"] != self.session or config["peer_id"] != self.config["peer_id"]
                or config["topic"] != self.config["topic"]):
            raise ValueError("channel configuration changed")
        self.config["label"] = config["label"]
        with closing(self.connect()) as db, db:
            if not self._owns_listener(db, token):
                return False
            db.execute("UPDATE state SET heartbeat=?", (now,))
            row = db.execute("SELECT desired,deadline FROM state").fetchone()
            if row["desired"] == 0 or row["deadline"] <= now:
                db.execute("UPDATE state SET desired=0,heartbeat=0")
                return False
            if row["desired"] == 1:
                policy, registry = load_policy(self.root)
                negotiation = db.execute("SELECT * FROM negotiation").fetchone()
                current = advertisement(registry, policy, bool(negotiation["legacy"]))
                encoded = json.dumps(current, sort_keys=True, separators=(",", ":"))
                if encoded != negotiation["advertised"]:
                    self._advertise(db)
        if self.peer is None:
            raise ValueError("peer not paired")
        events = self.transport.read_events(self.config["topic"], self.identity.peer_id,
                                            {self.peer["peer_id"]: self.peer})
        policy, registry = load_policy(self.root)
        runtime = self.task_runtime() if (self.root / "tasks.sqlite").exists() else None
        remote_closed = False
        for event_id, envelope in events:
            event_key = event_id + ":" + envelope["id"]
            with closing(self.connect()) as db:
                if db.execute("SELECT 1 FROM events WHERE id=?", (event_key,)).fetchone():
                    continue
            try:
                packet = _json(open_envelope(envelope, self.peer, self.identity, self.box))
            except (ValueError, UnicodeError, InvalidTag, RecursionError):
                continue
            if os.path.lexists(self.root / "ratchet-required") and (
                    isinstance(packet, dict) and packet.get("type") in (
                        "latch.task.v1", "latch.task.result.v1", "latch.task.receipt.v1")
                    or isinstance(packet, dict) and packet.get("kind") in ("message", "typed")):
                continue
            if isinstance(packet, dict) and packet.get("type") in (
                    "latch.task.v1", "latch.task.result.v1", "latch.task.receipt.v1"):
                with closing(self.connect()) as db:
                    local = db.execute("SELECT desired,deadline,accept_after FROM state").fetchone()
                    active = (local["desired"] == 1 and local["deadline"] > now
                              and envelope["created"] >= local["accept_after"])
                    owned = self._owns_listener(db, token)
                if active and owned:
                    with closing(self.connect()) as db:
                        features = json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0])
                    if TASKS not in features:
                        continue
                    runtime = runtime or self.task_runtime()
                    try:
                        runtime.accept(event_id, envelope)
                    except Exception:
                        # Invalid or unauthorized tasks never reach a handler.
                        pass
                continue
            if (not isinstance(packet, dict) or set(packet) != {"v", "session", "kind", "label", "body", "reply"}
                    or type(packet["v"]) is not int or packet["v"] != 1 or packet["session"] != self.session
                    or packet["kind"] not in ("open", "message", "typed", "close", "ack")
                    or not isinstance(packet["label"], str)
                    or not 1 <= len(packet["label"].encode()) <= 80):
                continue
            kind = packet["kind"]
            if kind == "ack":
                try:
                    _uuid(packet["reply"])
                except (ValueError, TypeError):
                    continue
                if packet["body"] is not None:
                    continue
            elif kind != "open" and packet["reply"] is not None:
                continue
            if kind == "close" and packet["body"] is not None:
                continue
            if kind == "open":
                try:
                    validate_advertisement(packet["body"])
                    if packet["reply"] is not None:
                        _uuid(packet["reply"])
                except (ValueError, TypeError):
                    continue
            if kind == "typed":
                try:
                    registry.validate(packet["body"])
                    if packet["body"]["type"] not in policy["types"]:
                        continue
                except (ValueError, TypeError):
                    continue
            if kind == "message" and (not isinstance(packet["body"], str)
                                      or not 1 <= len(packet["body"].encode()) <= MAX_TEXT):
                continue
            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if not self._owns_listener(db, token):
                    return False
                local = db.execute("SELECT accept_after,desired FROM state").fetchone()
                if kind in ("message", "typed") and local["desired"] != 1:
                    continue
                if kind in ("open", "message", "typed", "close") and envelope["created"] < local["accept_after"]:
                    continue
                if kind == "open" and local["desired"] != 1:
                    continue
                if kind in ("message", "typed"):
                    negotiation = db.execute("SELECT * FROM negotiation").fetchone()
                    features = json.loads(db.execute("SELECT features FROM capabilities").fetchone()[0])
                    if kind == "message" and (not negotiation["legacy"] or TEXT not in features):
                        continue
                    if kind == "typed":
                        name = packet["body"]["type"]
                        remote = json.loads(negotiation["remote_types"])
                        if COMMANDS not in features or remote.get(name) != registry.fingerprints([name])[name]:
                            continue
                if db.execute("SELECT 1 FROM events WHERE id=?", (event_key,)).fetchone():
                    continue
                db.execute("DELETE FROM events WHERE expires<=?", (now,))
                if db.execute("SELECT COUNT(*) FROM events").fetchone()[0] >= 100000:
                    raise ValueError("event capacity exceeded")
                db.execute("INSERT INTO events VALUES(?,?)", (event_key, envelope["expires"]))
                duplicate = db.execute("SELECT 1 FROM incoming WHERE id=?", (envelope["id"],)).fetchone()
                if duplicate:
                    if kind != "ack":
                        self._queue_ack(db, envelope["id"])
                    continue
                if kind == "typed" and packet["body"]["type"] == "latch.cancel.v1":
                    if "task.cancel" not in policy["actions"]:
                        continue
                    runtime = runtime or self.task_runtime()
                    runtime.cancel_incoming(envelope["sender"], packet["body"]["body"]["task_id"])
                if kind == "ack":
                    if not isinstance(packet["reply"], str):
                        continue
                    db.execute("UPDATE outgoing SET acked=1 WHERE id=? AND acked=0", (packet["reply"],))
                else:
                    self._queue_ack(db, envelope["id"])
                    if kind == "open":
                        body = packet["body"]
                        revision = db.execute("SELECT remote_revision FROM negotiation").fetchone()[0]
                        if body["revision"] >= revision:
                            db.execute("UPDATE state SET remote=1")
                            db.execute("UPDATE capabilities SET features=?", (json.dumps(body["features"]),))
                            db.execute("UPDATE negotiation SET remote_revision=?,remote_types=?",
                                       (body["revision"], json.dumps(body["types"], sort_keys=True)))
                            if packet["reply"] is None:
                                self._advertise(db, reply=envelope["id"])
                    elif kind == "close":
                        db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
                        db.execute("UPDATE state SET desired=2,deadline=? WHERE desired=1", (now + 60,))
                        remote_closed = True
                    elif kind in ("message", "typed"):
                        db.execute("INSERT INTO incoming(id,envelope) VALUES(?,?)",
                                   (envelope["id"], canonical(envelope).decode()))
                # Keep control IDs for replay suppression without storing plaintext.
                if kind not in ("message", "typed"):
                    db.execute("INSERT OR IGNORE INTO incoming(id,envelope,seen) VALUES(?,?,1)",
                               (envelope["id"], canonical(envelope).decode()))
        if remote_closed:
            self.cancel_task_delivery()
        if runtime and not os.path.lexists(self.root / "ratchet-required"):
            with closing(self.connect()) as db:
                active = self._owns_listener(db, token) and db.execute(
                    "SELECT desired FROM state").fetchone()[0] == 1
            if active:
                runtime.dispatch()
        with closing(self.connect()) as db:
            required = int(os.path.lexists(self.root / "ratchet-required"))
            due = db.execute("""SELECT * FROM outgoing WHERE acked=0 AND control=0 AND due<=? AND attempts<12
                                AND (?=0 OR kind IN ('open','close','ack')) ORDER BY due,rowid LIMIT 20""",
                             (now, required)).fetchall()
            # ACK packets need one publish, so they are represented separately below.
            controls = db.execute("SELECT * FROM outgoing WHERE control=1 AND attempts<12 AND due<=? ORDER BY due,rowid LIMIT 20",
                                  (now,)).fetchall()
        batch = list(controls) + list(due)
        adaptive = (self.root / "routes.json").exists()
        if adaptive:
            data = [row for row in due if not row["control"]]
            batch = []
            for index in range(max(len(controls), len(data))):
                if index < len(controls):
                    batch.append(controls[index])
                if index < len(data):
                    batch.append(data[index])
            batch = batch[:4]
        batch_started = time.monotonic()
        for row in batch:
            if os.path.lexists(self.root / "ratchet-required") and row["kind"] not in ("open", "close", "ack"):
                continue
            if adaptive and time.monotonic() - batch_started >= 20:
                break
            with closing(self.connect()) as db:
                if not self._owns_listener(db, token) or db.execute("SELECT desired FROM state").fetchone()[0] == 0:
                    return False
            envelope = json.loads(row["envelope"])
            try:
                self.transport.publish(self.config["topic"], envelope, self.public)
            except OSError:
                pass
            else:
                if row["control"]:
                    with closing(self.connect()) as db, db:
                        db.execute("UPDATE outgoing SET attempts=12 WHERE id=?", (row["id"],))
                    continue
            with closing(self.connect()) as db, db:
                db.execute("UPDATE outgoing SET attempts=attempts+1,due=? WHERE id=?",
                           (int(time.time()) + min(60, 5 * 2 ** min(row["attempts"], 4)), row["id"]))
        with closing(self.connect()) as db, db:
            if not self._owns_listener(db, token):
                return False
            row = db.execute("SELECT desired FROM state").fetchone()
            required = int(os.path.lexists(self.root / "ratchet-required"))
            if row[0] == 2 and not db.execute("SELECT 1 FROM outgoing WHERE acked=0 AND attempts<12 AND (?=0 OR kind IN ('open','close','ack'))", (required,)).fetchone() and not db.execute(
                    "SELECT 1 FROM outgoing WHERE control=1 AND attempts<12").fetchone():
                db.execute("UPDATE state SET desired=0,heartbeat=0")
                return False
        return True

    def run(self, *, interval=10):
        if not 1 <= interval <= 300:
            raise ValueError("invalid listener interval")
        if interval == 10 and (self.root / "routes.json").exists():
            interval = 5
        from .supervisor import listener_token
        token = listener_token()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute("SELECT token,pid,started FROM listener").fetchone()
            if previous["token"] and previous["pid"] and not process_alive(previous["pid"], previous["started"]):
                db.execute("UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?", (previous["token"],))
            changed = db.execute("UPDATE listener SET token=?,until=?,error=NULL,pid=?,started=? WHERE until<=?",
                                 (token, int(time.time()) + 120, os.getpid(), process_start(os.getpid()), int(time.time()))).rowcount
            if not changed:
                return
        delay = interval
        try:
            while True:
                if hasattr(self.transport, "start"):
                    self.transport.start()
                with closing(self.connect()) as db, db:
                    changed = db.execute("UPDATE listener SET until=? WHERE token=?",
                                         (int(time.time()) + 120, token)).rowcount
                    if not changed:
                        return
                try:
                    active = self.tick(token=token)
                    with closing(self.connect()) as db, db:
                        db.execute("UPDATE listener SET error=NULL WHERE token=?", (token,))
                    if not active:
                        return
                    delay = interval
                except (OSError, ValueError, sqlite3.Error) as exc:
                    with closing(self.connect()) as db, db:
                        db.execute("UPDATE listener SET error=? WHERE token=?", (type(exc).__name__, token))
                        row = db.execute("SELECT deadline FROM state").fetchone()
                        if row[0] <= int(time.time()):
                            db.execute("UPDATE state SET desired=0,heartbeat=0")
                            return
                    delay = min(300, delay * 2)
                until = time.monotonic() + delay
                with closing(self.connect()) as db:
                    previous = db.execute("SELECT desired FROM state").fetchone()[0]
                while time.monotonic() < until:
                    time.sleep(min(1, max(0, until - time.monotonic())))
                    with closing(self.connect()) as db:
                        current = db.execute("SELECT desired,deadline FROM state").fetchone()
                    if current["desired"] != previous or current["deadline"] <= int(time.time()):
                        break
        finally:
            if hasattr(self.transport, "close"):
                self.transport.close()
            with closing(self.connect()) as db, db:
                db.execute("UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?", (token,))

    def launch(self):
        options = ({"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
                   if os.name == "nt" else {"start_new_session": True})
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.Popen([sys.executable, "-m", "latch.channel", "--state", str(self.root), "_supervise"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                close_fds=True, env=env, **options)

    def wait_for_listener(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.status()["listener_alive"]:
                break
            time.sleep(0.1)


def _write_config(path, config):
    temp = path.with_name("channel.tmp-" + secrets.token_hex(8))
    _new_file(temp, config, private=True)
    os.replace(temp, path)


def setup(directory, label, offer=None, expected=None):
    if not isinstance(label, str) or not 1 <= len(label) <= 80:
        raise ValueError("label must contain 1 to 80 characters")
    if offer is not None:
        if set(offer) != {"v", "session", "topic", "label", "descriptor"} or offer["v"] != 1:
            raise ValueError("invalid offer")
        verify_descriptor(offer["descriptor"], expected)
        _uuid(offer["session"])
        NtfyTransport()._url(offer["topic"])
    root = Path(directory).resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(root.iterdir()):
        raise ValueError("state directory must be empty")
    if os.name == "posix" and root.stat().st_mode & 0o077:
        raise ValueError("state directory must be private")
    identity, box = Identity.generate(), X25519PrivateKey.generate()
    identity.save(root / "identity.json")
    _new_file(root / "box.json", {"private_key": box.private_bytes_raw().hex()}, private=True)
    config = {"v": 1, "label": label, "session": offer["session"] if offer else str(uuid.uuid4()),
              "topic": offer["topic"] if offer else "latch-" + secrets.token_hex(24),
              "peer_id": expected if offer else None}
    _new_file(root / "channel.json", config, private=True)
    if offer:
        _new_file(root / "peer.json", offer["descriptor"])
    return offer_data(root)


def offer_data(directory):
    root = Path(directory)
    config = _read(root / "channel.json")
    public = descriptor(Identity.load(root / "identity.json"), _box_key(root / "box.json"))
    return {"v": 1, "session": config["session"], "topic": config["topic"],
            "label": config["label"], "descriptor": public}


def pair(directory, offer, expected):
    root = Path(directory)
    config = _read(root / "channel.json")
    if (set(offer) != {"v", "session", "topic", "label", "descriptor"} or offer["v"] != 1
            or offer["session"] != config["session"] or offer["topic"] != config["topic"]):
        raise ValueError("offer does not match this session")
    peer = verify_descriptor(offer["descriptor"], expected)
    if peer["peer_id"] == offer_data(root)["descriptor"]["peer_id"] or config["peer_id"]:
        raise ValueError("already paired or self-pairing")
    _new_file(root / "peer.json", peer)
    config["peer_id"] = expected
    _write_config(root / "channel.json", config)


def _set_label(root, label):
    if not isinstance(label, str) or not 1 <= len(label.encode()) <= 80:
        raise ValueError("invalid label")
    config = _read(root / "channel.json")
    config["label"] = label
    _write_config(root / "channel.json", config)
    return {"label": label}


def execute_command(channel, operation, *, allow_task=False, allow_sensitive=False, parameters=None):
    """Execute an explicitly submitted local command. Peer text never reaches this function."""
    op = operation["op"]
    if op == "macro":
        policy, registry = load_policy(channel.root)
        steps = expand_macro(operation["name"], parameters or {}, policy["macros"], registry)
        if any(s["op"] == "task" for s in steps) and not allow_task:
            raise PermissionError("macro requires task authorization")
        if any(s["op"] == "send" and s["value"]["type"] == "latch.secret_ref.v1" for s in steps) and not allow_sensitive:
            raise PermissionError("macro requires sensitive authorization")
        if any(s["op"] == "send" and s["value"]["type"] == "latch.cancel.v1" for s in steps) and not allow_task:
            raise PermissionError("macro requires cancellation authorization")
        return [execute_command(channel, step, allow_task=allow_task, allow_sensitive=allow_sensitive)
                for step in steps]
    if op in ("send", "send_type"):
        return {"id": channel.send_typed(operation["value"], allow_sensitive=allow_sensitive, allow_cancel=allow_task)}
    if op == "task":
        return {"task_id": channel.submit_task(operation["action"], operation["arguments"], authorized=allow_task)}
    if op in ("open", "server.on"):
        channel.start()
        channel.launch()
        channel.wait_for_listener()
        return channel.status()
    if op == "close":
        channel.close()
        if channel.status()["state"] == "closing" and not channel.status()["listener_alive"]:
            channel.launch()
        return channel.status()
    if op == "server.off":
        channel.stop()
        return channel.status()
    if op in ("status", "server.status"):
        return channel.status()
    if op == "inbox":
        return {"messages": channel.inbox()}
    if op == "label":
        return _set_label(channel.root, operation["value"])
    if op == "result":
        return channel.task_runtime().store.status(operation["id"], channel.identity, channel.box)
    if op == "ack":
        with closing(channel.connect()) as db:
            row = db.execute("SELECT acked,attempts FROM outgoing WHERE id=?", (operation["id"],)).fetchone()
        if not row:
            raise ValueError("unknown message")
        return {"id": operation["id"], "receipt": {0: "pending", 1: "received", 2: "cancelled"}[row["acked"]],
                "attempts": row["attempts"]}
    if op == "help":
        return {"commands": ["/msg", "/context", "/secret", "/type", "/task", "/result", "/ack", "/open", "/close",
                             "/server on|off|status", "/inbox", "/status", "/label", "/macro", "/help"]}
    raise ValueError("unsupported command")


def main():
    parser = argparse.ArgumentParser(description="Latch collaboration channel")
    parser.add_argument("--state", default=str(Path.home() / ".latch" / "channel"),
                        help="Private local channel directory (default: ~/.latch/channel)")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("setup", "join"):
        sub = commands.add_parser(name)
        sub.add_argument("--label", required=True)
        sub.add_argument("--offer-out", help="Write the public offer to a new file")
        if name == "join":
            sub.add_argument("--offer", required=True)
            sub.add_argument("--expected-peer-id", required=True)
    sub = commands.add_parser("offer")
    sub.add_argument("--output", help="Write the public offer to a new file")
    sub = commands.add_parser("pair")
    sub.add_argument("--offer", required=True)
    sub.add_argument("--expected-peer-id", required=True)
    sub = commands.add_parser("label")
    sub.add_argument("label")
    sub = commands.add_parser("open")
    sub.add_argument("--seconds", type=int, default=SESSION_SECONDS)
    commands.add_parser("send", help="Read a structured message from stdin")
    sub = commands.add_parser("retry", help="Retry an exhausted unexpired envelope with the same ID")
    sub.add_argument("id")
    commands.add_parser("send-legacy", help="Send raw text only when compatibility is negotiated")
    sub = commands.add_parser("compat", help="Configure explicit legacy text compatibility")
    sub.add_argument("mode", choices=("on", "off"))
    commands.add_parser("inbox")
    sub = commands.add_parser("inbox-claim", help="Lease inbox messages for explicit completion")
    sub.add_argument("--seconds", type=int, default=60)
    sub.add_argument("--limit", type=int, default=20)
    commands.add_parser("inbox-complete", help="Read an id and lease token as JSON from stdin")
    sub = commands.add_parser("wait", help="Wait briefly for unread messages")
    sub.add_argument("--seconds", type=int, default=30)
    commands.add_parser("status")
    commands.add_parser("close")
    sub = commands.add_parser("command", help="Read one slash command from stdin")
    sub.add_argument("--allow-task", action="store_true", help="Authorize task dispatch")
    sub.add_argument("--allow-sensitive", action="store_true", help="Authorize sending a secret reference")
    sub.add_argument("--parameters", type=Path, help="JSON parameters for a local macro")
    sub = commands.add_parser("policy", help="Manage local type and task grants")
    policy_commands = sub.add_subparsers(dest="policy_command", required=True)
    policy_commands.add_parser("list")
    for name in ("grant", "revoke"):
        p = policy_commands.add_parser(name)
        p.add_argument("category", choices=("type", "action"))
        p.add_argument("name")
    sub = commands.add_parser("config", help="Inspect or import local command configuration")
    config_commands = sub.add_subparsers(dest="config_command", required=True)
    config_commands.add_parser("show")
    p = config_commands.add_parser("import")
    p.add_argument("--file", required=True, type=Path)
    server = commands.add_parser("server", help="Control the local communication listener")
    server_commands = server.add_subparsers(dest="server_command", required=True)
    sub = server_commands.add_parser("on")
    sub.add_argument("--seconds", type=int, default=SESSION_SECONDS)
    sub = server_commands.add_parser("run", help="Run the supervisor in the foreground")
    sub.add_argument("--open", action="store_true", help="Open the channel if it is closed")
    sub.add_argument("--seconds", type=int, default=SESSION_SECONDS)
    server_commands.add_parser("off")
    server_commands.add_parser("status")
    commands.add_parser("_listen", help=argparse.SUPPRESS)
    commands.add_parser("_supervise", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.command == "server" and args.server_command != "run":
        args.command = {"on": "open", "off": "_stop", "status": "status"}[args.server_command]
    try:
        root = Path(args.state)
        if args.command in ("setup", "join"):
            result = setup(root, args.label, _read(args.offer) if args.command == "join" else None,
                           args.expected_peer_id if args.command == "join" else None)
        elif args.command == "offer":
            result = offer_data(root)
        elif args.command == "pair":
            pair(root, _read(args.offer), args.expected_peer_id)
            result = {"status": "paired"}
        elif args.command == "label":
            result = _set_label(root, args.label)
        elif args.command in ("policy", "config"):
            policy, registry = load_policy(root)
            if args.command == "config" and args.config_command == "import":
                if args.file.stat().st_size > 32768:
                    raise ValueError("configuration too large")
                policy = _read(args.file)
                validate_policy(policy)
                _write_config(root / "commands.json", policy)
            elif args.command == "policy" and args.policy_command != "list":
                key = "types" if args.category == "type" else "actions"
                allowed = registry.schemas if key == "types" else LOCAL_ACTIONS
                if args.name not in allowed:
                    raise ValueError("unknown permission")
                values = set(policy[key])
                if args.policy_command == "grant":
                    values.add(args.name)
                else:
                    values.discard(args.name)
                policy[key] = sorted(values)
                validate_policy(policy)
                _write_config(root / "commands.json", policy)
            result = policy
        else:
            channel = Channel(root)
            if args.command == "server" and args.server_command == "run":
                import signal
                from .supervisor import supervise
                if args.open:
                    channel.start(args.seconds)
                status = channel.status()
                if status["state"] not in ("open", "closing"):
                    return
                if status["supervisor_alive"]:
                    raise ValueError("an open channel without a live supervisor is required")
                def interrupt(signum, frame):
                    raise KeyboardInterrupt
                previous = signal.signal(signal.SIGTERM, interrupt)
                try:
                    supervise(channel)
                except KeyboardInterrupt:
                    pass
                finally:
                    signal.signal(signal.SIGTERM, previous)
                return
            if args.command == "_listen":
                channel.run()
                return
            if args.command == "_supervise":
                from .supervisor import supervise
                supervise(channel)
                return
            if args.command == "open":
                channel.start(args.seconds)
                channel.launch()
                channel.wait_for_listener()
                result = channel.status()
            elif args.command == "command":
                text = sys.stdin.read(8193)
                if text.endswith("\n"):
                    text = text[:-1].removesuffix("\r")
                operation = parse_command(text)
                params = None
                if args.parameters:
                    from .commands import _json
                    if args.parameters.stat().st_size > 8192:
                        raise ValueError("parameters too large")
                    params = _json(args.parameters.read_text(encoding="utf-8"))
                if params is not None and operation["op"] != "macro":
                    raise ValueError("parameters require a macro")
                result = execute_command(channel, operation, allow_task=args.allow_task,
                                         allow_sensitive=args.allow_sensitive, parameters=params)
            elif args.command == "_stop":
                channel.stop()
                result = channel.status()
            elif args.command == "close":
                channel.close()
                if channel.status()["state"] == "closing" and not channel.status()["listener_alive"]:
                    channel.launch()
                result = channel.status()
            elif args.command == "send":
                result = {"id": channel.send(sys.stdin.read(MAX_TEXT + 1))}
            elif args.command == "retry":
                result = channel.retry(args.id)
            elif args.command == "send-legacy":
                result = {"id": channel.send_legacy(sys.stdin.read(MAX_TEXT + 1))}
            elif args.command == "compat":
                result = channel.set_legacy(args.mode == "on")
            elif args.command == "inbox":
                result = {"messages": channel.inbox()}
            elif args.command == "inbox-claim":
                result = {"messages": channel.claim_inbox(args.seconds, args.limit)}
            elif args.command == "inbox-complete":
                data = _json(sys.stdin.read(1025))
                if not isinstance(data, dict) or set(data) != {"id", "token"}:
                    raise ValueError("invalid inbox completion")
                result = channel.complete_inbox(data["id"], data["token"])
            elif args.command == "wait":
                if not 1 <= args.seconds <= 60:
                    raise ValueError("wait duration must be from 1 to 60 seconds")
                deadline = time.monotonic() + args.seconds
                while True:
                    messages = channel.inbox()
                    status = channel.status()
                    if messages or status["state"] != "open" or time.monotonic() >= deadline:
                        result = {"messages": messages, "state": status["state"]}
                        break
                    time.sleep(min(1, max(0, deadline - time.monotonic())))
            else:
                result = channel.status()
        output = getattr(args, "offer_out", None) or getattr(args, "output", None)
        if output:
            _new_file(output, result)
            result = {"status": "written", "offer": str(output), "peer_id": result["descriptor"]["peer_id"]}
        print(json.dumps(result, ensure_ascii=True))
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        parser.exit(1, "Latch channel failed: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()
