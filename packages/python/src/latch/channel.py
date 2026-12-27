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
from .ntfy_transport import NtfyTransport
from .secure_mail import (_box_key, _new_file, _private_database, canonical, descriptor,
                          open_envelope, seal, verify_descriptor)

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

    def __init__(self, directory, transport=None):
        self.root = Path(directory).resolve()
        self.identity = Identity.load(self.root / "identity.json")
        self.box = _box_key(self.root / "box.json")
        self.public = descriptor(self.identity, self.box)
        self.config = _read(self.root / "channel.json")
        self.peer = None
        if (self.root / "peer.json").exists():
            self.peer = verify_descriptor(_read(self.root / "peer.json"), self.config["peer_id"])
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
                    control INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS incoming (
                    id TEXT PRIMARY KEY, envelope TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS listener (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), token TEXT, until INTEGER NOT NULL DEFAULT 0,
                    error TEXT);
                INSERT OR IGNORE INTO listener(singleton) VALUES(1);
            """)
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
        db.execute("INSERT INTO outgoing(id,envelope,due,acked,control) VALUES(?,?,?,?,?)",
                   (envelope["id"], canonical(envelope).decode(), int(time.time()),
                    int(kind == "ack"), int(kind == "ack")))
        return envelope["id"]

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
            self._queue(db, "open")
        return True

    def send(self, text):
        if not isinstance(text, str) or not 1 <= len(text.encode()) <= MAX_TEXT:
            raise ValueError("message must contain 1 to 2000 UTF-8 bytes")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT desired,deadline FROM state").fetchone()
            if row["desired"] != 1 or row["deadline"] <= int(time.time()):
                raise ValueError("channel is closed")
            if db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0] >= 1000:
                raise ValueError("outbox full")
            return self._queue(db, "message", text)

    def close(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT desired FROM state").fetchone()
            if row["desired"] != 1:
                return False
            db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
            self._queue(db, "close")
            db.execute("UPDATE state SET desired=2,deadline=?", (int(time.time()) + 60,))
        return True

    def stop(self):
        """Stop the local listener and cancel queued deliveries immediately."""
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE state SET desired=0,deadline=0,heartbeat=0,remote=0")
            db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
            db.execute("UPDATE outgoing SET attempts=12 WHERE control=1")
            db.execute("UPDATE listener SET token=NULL,until=0,error=NULL")

    @staticmethod
    def _owns_listener(db, token):
        return token is None or db.execute("SELECT token FROM listener").fetchone()[0] == token

    def status(self):
        with closing(self.connect()) as db:
            row = dict(db.execute("SELECT * FROM state").fetchone())
            row["pending"] = db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0]
            row["exhausted"] = db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0 AND attempts>=12").fetchone()[0]
            row["unread"] = db.execute("SELECT COUNT(*) FROM incoming WHERE seen=0").fetchone()[0]
            row["listener_error"] = db.execute("SELECT error FROM listener").fetchone()[0]
        row["listener_alive"] = int(time.time()) - row["heartbeat"] < 15
        row["state"] = {0: "closed", 1: "open", 2: "closing"}[row.pop("desired")]
        if row["state"] != "closed" and row["deadline"] <= int(time.time()):
            row["state"] = "expired"
        row["label"] = self.config["label"]
        row["peer_id"] = self.config.get("peer_id")
        return row

    def inbox(self):
        result = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for row in db.execute("SELECT * FROM incoming WHERE seen=0 ORDER BY rowid").fetchall():
                envelope = json.loads(row["envelope"])
                packet = json.loads(open_envelope(envelope, self.peer, self.identity, self.box,
                                                  now=envelope["created"]))
                result.append({"id": row["id"], "label": packet["label"], "text": packet["body"]})
                db.execute("UPDATE incoming SET seen=1 WHERE id=?", (row["id"],))
        return result

    def tick(self, *, token=None):
        now = int(time.time())
        config = _read(self.root / "channel.json")
        if config["session"] != self.session or config["peer_id"] != self.config["peer_id"]:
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
        if self.peer is None:
            raise ValueError("peer not paired")
        events = self.transport.read_events(self.config["topic"], self.identity.peer_id,
                                            {self.peer["peer_id"]: self.peer})
        for event_id, envelope in events:
            try:
                packet = json.loads(open_envelope(envelope, self.peer, self.identity, self.box))
            except (ValueError, UnicodeError, InvalidTag):
                continue
            if (not isinstance(packet, dict) or set(packet) != {"v", "session", "kind", "label", "body", "reply"}
                    or packet["v"] != 1 or packet["session"] != self.session
                    or packet["kind"] not in ("open", "message", "close", "ack")
                    or not isinstance(packet["label"], str) or len(packet["label"]) > 80):
                continue
            kind = packet["kind"]
            if kind == "message" and (not isinstance(packet["body"], str)
                                      or not 1 <= len(packet["body"].encode()) <= MAX_TEXT):
                continue
            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if not self._owns_listener(db, token):
                    return False
                local = db.execute("SELECT accept_after,desired FROM state").fetchone()
                if kind == "message" and local["desired"] != 1:
                    continue
                if kind in ("message", "close") and envelope["created"] < local["accept_after"]:
                    continue
                event_key = event_id + ":" + envelope["id"]
                if db.execute("SELECT 1 FROM events WHERE id=?", (event_key,)).fetchone():
                    continue
                db.execute("DELETE FROM events WHERE expires<=?", (now,))
                if db.execute("SELECT COUNT(*) FROM events").fetchone()[0] >= 100000:
                    raise ValueError("event capacity exceeded")
                db.execute("INSERT INTO events VALUES(?,?)", (event_key, envelope["expires"]))
                duplicate = db.execute("SELECT 1 FROM incoming WHERE id=?", (envelope["id"],)).fetchone()
                if duplicate:
                    if kind != "ack":
                        self._queue(db, "ack", reply=envelope["id"])
                    continue
                if kind == "ack":
                    if not isinstance(packet["reply"], str):
                        continue
                    db.execute("UPDATE outgoing SET acked=1 WHERE id=? AND acked=0", (packet["reply"],))
                else:
                    self._queue(db, "ack", reply=envelope["id"])
                    if kind == "open":
                        db.execute("UPDATE state SET remote=1")
                    elif kind == "close":
                        db.execute("UPDATE outgoing SET acked=2 WHERE acked=0")
                        db.execute("UPDATE state SET desired=2,deadline=? WHERE desired=1", (now + 60,))
                    elif kind == "message" and db.execute("SELECT desired FROM state").fetchone()[0] == 1:
                        db.execute("INSERT INTO incoming(id,envelope) VALUES(?,?)",
                                   (envelope["id"], canonical(envelope).decode()))
                # Keep control IDs for replay suppression without storing plaintext.
                if kind != "message":
                    db.execute("INSERT OR IGNORE INTO incoming(id,envelope,seen) VALUES(?,?,1)",
                               (envelope["id"], canonical(envelope).decode()))
        with closing(self.connect()) as db:
            due = db.execute("SELECT * FROM outgoing WHERE acked=0 AND due<=? AND attempts<12 LIMIT 20",
                             (now,)).fetchall()
            # ACK packets need one publish, so they are represented separately below.
            controls = db.execute("SELECT * FROM outgoing WHERE control=1 AND attempts<12 AND due<=? LIMIT 20",
                                  (now,)).fetchall()
        for row in list(controls) + list(due):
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
                           (now + min(60, 5 * 2 ** min(row["attempts"], 4)), row["id"]))
        with closing(self.connect()) as db, db:
            if not self._owns_listener(db, token):
                return False
            row = db.execute("SELECT desired FROM state").fetchone()
            if row[0] == 2 and not db.execute("SELECT 1 FROM outgoing WHERE acked=0 AND attempts<12").fetchone() and not db.execute(
                    "SELECT 1 FROM outgoing WHERE control=1 AND attempts<12").fetchone():
                db.execute("UPDATE state SET desired=0,heartbeat=0")
                return False
        return True

    def run(self, *, interval=10):
        if not 1 <= interval <= 300:
            raise ValueError("invalid listener interval")
        token = secrets.token_hex(16)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE listener SET token=?,until=?,error=NULL WHERE until<=?",
                                 (token, int(time.time()) + 120, int(time.time()))).rowcount
            if not changed:
                return
        delay = interval
        try:
            while True:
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
            with closing(self.connect()) as db, db:
                db.execute("UPDATE listener SET token=NULL,until=0 WHERE token=?", (token,))

    def launch(self):
        options = ({"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
                   if os.name == "nt" else {"start_new_session": True})
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.Popen([sys.executable, "-m", "latch.channel", "--state", str(self.root), "_listen"],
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
    commands.add_parser("send", help="Read message text from stdin")
    commands.add_parser("inbox")
    sub = commands.add_parser("wait", help="Wait briefly for unread messages")
    sub.add_argument("--seconds", type=int, default=30)
    commands.add_parser("status")
    commands.add_parser("close")
    server = commands.add_parser("server", help="Control the local communication listener")
    server_commands = server.add_subparsers(dest="server_command", required=True)
    sub = server_commands.add_parser("on")
    sub.add_argument("--seconds", type=int, default=SESSION_SECONDS)
    server_commands.add_parser("off")
    server_commands.add_parser("status")
    commands.add_parser("_listen", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.command == "server":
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
            if not 1 <= len(args.label) <= 80:
                raise ValueError("label must contain 1 to 80 characters")
            config = _read(root / "channel.json")
            config["label"] = args.label
            _write_config(root / "channel.json", config)
            result = {"label": args.label}
        else:
            channel = Channel(root)
            if args.command == "_listen":
                channel.run()
                return
            if args.command == "open":
                channel.start(args.seconds)
                if not channel.status()["listener_alive"]:
                    channel.launch()
                    channel.wait_for_listener()
                result = channel.status()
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
            elif args.command == "inbox":
                result = {"messages": channel.inbox()}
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
