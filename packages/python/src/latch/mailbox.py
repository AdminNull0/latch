"""Optional, self-hosted, durable agent mailbox over Latch."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import sys
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path

from .identity import Identity
from .peer import PeerClient, PeerServer
from .privatefile import write_private_file

SCOPES = {name: name for name in ("mail.send", "mail.list", "mail.read", "mail.ack")}


def valid_peer(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def load_clients(path: Path) -> dict[str, list[str]]:
    with path.open("r", encoding="utf-8") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise ValueError("clients_file_too_large")
    data = json.loads(raw)
    if not isinstance(data, dict) or not data or len(data) > 4096:
        raise ValueError("invalid_clients")
    for peer, scopes in data.items():
        if (not valid_peer(peer) or not isinstance(scopes, list) or not scopes
                or any(not isinstance(s, str) or s not in SCOPES for s in scopes)):
            raise ValueError("invalid_clients")
    return data


class Mailbox:
    def __init__(self, path: Path, clients: dict[str, list[str]], max_messages: int = 100000):
        if max_messages < 1:
            raise ValueError("invalid_capacity")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self.path = path
        self.clients = clients
        self.max_messages = max_messages
        with closing(self.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL,
                recipient TEXT NOT NULL, request_key TEXT NOT NULL, body TEXT NOT NULL,
                created INTEGER NOT NULL, acknowledged INTEGER,
                UNIQUE(sender, request_key))""")
            db.execute("CREATE INDEX IF NOT EXISTS recipient_id ON messages(recipient, id)")

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=1)

    def authorize(self, peer: str, task: str, args: dict) -> bool:
        if task not in self.clients.get(peer, []) or not isinstance(args, dict):
            return False
        if task == "mail.send":
            if set(args) != {"to", "body", "key"} or not valid_peer(args["to"]) or args["to"] not in self.clients:
                return False
            if not isinstance(args["body"], str) or not 1 <= len(args["body"].encode("utf-8")) <= 4096:
                return False
            try:
                return isinstance(args["key"], str) and str(uuid.UUID(args["key"])) == args["key"]
            except ValueError:
                return False
        if task == "mail.list":
            return (not set(args) - {"after", "limit"}
                    and type(args.get("after", 0)) is int and 0 <= args.get("after", 0) < 2**63
                    and type(args.get("limit", 50)) is int and 1 <= args.get("limit", 50) <= 100)
        if task in ("mail.read", "mail.ack"):
            return set(args) == {"id"} and type(args["id"]) is int and 1 <= args["id"] < 2**63
        return False

    def handle(self, message: dict) -> dict:
        peer = message["from"]
        task = message["payload"]["task"]
        args = message["payload"].get("args", {})
        if not self.authorize(peer, task, args):
            raise ValueError("access_denied")
        with closing(self.connect()) as db, db:
            if task == "mail.send":
                db.execute("BEGIN IMMEDIATE")
                old = db.execute("SELECT id, recipient, body FROM messages WHERE sender=? AND request_key=?",
                                 (peer, args["key"])).fetchone()
                if old:
                    status = "duplicate" if old[1:] == (args["to"], args["body"]) else "conflict"
                    result = {"status": status, "id": old[0]}
                elif db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] >= self.max_messages:
                    result = {"status": "capacity_exceeded"}
                else:
                    cursor = db.execute(
                        "INSERT INTO messages(sender,recipient,request_key,body,created) VALUES (?,?,?,?,?)",
                        (peer, args["to"], args["key"], args["body"], int(time.time())))
                    result = {"status": "accepted", "id": cursor.lastrowid}
            elif task == "mail.list":
                rows = db.execute(
                    "SELECT id,sender,created,acknowledged FROM messages WHERE recipient=? AND id>? ORDER BY id LIMIT ?",
                    (peer, args.get("after", 0), args.get("limit", 50))).fetchall()
                result = {"messages": [{"id": r[0], "sender": r[1], "created": r[2], "acknowledged": r[3]}
                                       for r in rows], "next_after": rows[-1][0] if rows else args.get("after", 0)}
            elif task == "mail.read":
                row = db.execute("SELECT id,sender,body,created,acknowledged FROM messages WHERE id=? AND recipient=?",
                                 (args["id"], peer)).fetchone()
                result = ({"status": "found", "id": row[0], "sender": row[1], "body": row[2],
                           "created": row[3], "acknowledged": row[4]} if row else {"status": "not_found"})
            else:
                db.execute("BEGIN IMMEDIATE")
                cursor = db.execute("UPDATE messages SET acknowledged=COALESCE(acknowledged,?) WHERE id=? AND recipient=?",
                                    (int(time.time()), args["id"], peer))
                result = {"status": "acknowledged" if cursor.rowcount else "not_found"}
        return {"payload": result}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="latch-mailbox")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--identity", type=Path, required=True)
    serve.add_argument("--clients", type=Path, required=True)
    serve.add_argument("--database", type=Path, required=True)
    serve.add_argument("--revocations", type=Path, required=True)
    serve.add_argument("--invites-dir", type=Path, required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--advertise-host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=18792)
    serve.add_argument("--ttl", type=int, default=3600)
    serve.add_argument("--max-messages", type=int, default=100000)
    serve.add_argument("--tls-rotate-seconds", type=int, default=604800)
    ask = sub.add_parser("ask")
    ask.add_argument("--identity", type=Path, required=True)
    ask.add_argument("--invite", type=Path, required=True)
    ask.add_argument("--expected-peer-id", required=True)
    ask.add_argument("--task", choices=SCOPES, required=True)
    args = parser.parse_args(argv)
    if args.command == "ask":
        raw = sys.stdin.read(65537)
        if len(raw) > 65536:
            parser.error("stdin exceeds the input limit")
        values = json.loads(raw)
        if not isinstance(values, dict):
            parser.error("stdin must contain a JSON object")
        result = PeerClient(Identity.load(args.identity), task_scopes=SCOPES,
                            expected_peer_id=args.expected_peer_id).ask(
                                args.invite.read_text(encoding="utf-8").strip(), task=args.task, args=values)
        print(json.dumps(result["payload"]))
        return 1 if result["type"] == "error" else 0
    if not 60 <= args.ttl <= 86400:
        parser.error("ttl must be between 60 and 86400 seconds")
    if not 60 <= args.tls_rotate_seconds <= 1209600:
        parser.error("tls-rotate-seconds must be between 60 and 1209600")
    clients = load_clients(args.clients)
    identity = Identity.load(args.identity) if args.identity.exists() else Identity.generate()
    if not args.identity.exists():
        identity.save(args.identity)
    args.revocations.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    mailbox = Mailbox(args.database, clients, args.max_messages)
    server = PeerServer(identity, host=args.host, port=args.port, task_scopes=SCOPES,
                        on_task=mailbox.handle, authorize=mailbox.authorize, revocation_db=str(args.revocations))
    stopped = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    try:
        server.start()
        rotation = time.monotonic() + args.tls_rotate_seconds
        while not stopped.is_set():
            if time.monotonic() >= rotation:
                server.rotate_tls()
                rotation = time.monotonic() + args.tls_rotate_seconds
            for peer, scopes in clients.items():
                token = server.invite(advertise_host=args.advertise_host, scopes=scopes,
                                      ttl_seconds=args.ttl, subject_peer_id=peer)
                write_private_file(args.invites_dir / (peer + ".invite"), token + "\n")
            write_private_file(args.invites_dir / "server.json", json.dumps({"peer_id": identity.peer_id}))
            print(json.dumps({"status": "ready", "peer_id": identity.peer_id}), flush=True)
            stopped.wait(min(args.ttl / 2, max(0, rotation - time.monotonic())))
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
