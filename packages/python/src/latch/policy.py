"""Optional self-hosted authorization authority for multiple Latch servers."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import threading
import time

from .identity import Identity
from .peer import PeerClient, PeerServer
from .privatefile import write_private_file

SCOPES = {"policy.decide": "policy.decide", "policy.revoke": "policy.revoke"}
HEX = re.compile(r"^[0-9a-f]{64}$")
TASK = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")


class PolicyAuthority:
    """SQLite serializes decisions and revocations across authority workers."""

    def __init__(self, path, *, requests_per_minute=120, admins=()):
        if not 1 <= requests_per_minute <= 100000:
            raise ValueError("invalid_rate_limit")
        self.path = str(Path(path).resolve())
        self.capacity = requests_per_minute
        self.admins = frozenset(admins)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS revoked (issuer TEXT, fingerprint TEXT, PRIMARY KEY(issuer,fingerprint))")
            db.execute("CREATE TABLE IF NOT EXISTS buckets (issuer TEXT, subject TEXT, tokens REAL, updated REAL, PRIMARY KEY(issuer,subject))")

    def connect(self):
        return sqlite3.connect(self.path, timeout=1)

    def authorize(self, peer, task, args):
        if task == "policy.decide":
            return (set(args) == {"issuer", "fingerprint", "subject", "task"}
                    and args["issuer"] == peer
                    and all(isinstance(args[k], str) and HEX.fullmatch(args[k]) for k in ("issuer", "fingerprint", "subject"))
                    and isinstance(args["task"], str) and TASK.fullmatch(args["task"]) is not None)
        if task == "policy.revoke":
            return (peer in self.admins and set(args) == {"issuer", "fingerprint"}
                    and all(isinstance(v, str) and HEX.fullmatch(v) for v in args.values()))
        return False

    def handle(self, message):
        task = message["payload"]["task"]
        args = message["payload"].get("args", {})
        if not self.authorize(message["from"], task, args):
            raise ValueError("access_denied")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if task == "policy.revoke":
                db.execute("INSERT OR IGNORE INTO revoked VALUES (?,?)", (args["issuer"], args["fingerprint"]))
                return {"payload": {"revoked": True}}
            issuer, subject = args["issuer"], args["subject"]
            if db.execute("SELECT 1 FROM revoked WHERE issuer=? AND fingerprint=?",
                          (issuer, args["fingerprint"])).fetchone():
                return {"payload": {"allowed": False}}
            now = time.time()
            row = db.execute("SELECT tokens,updated FROM buckets WHERE issuer=? AND subject=?", (issuer, subject)).fetchone()
            if row is None and db.execute("SELECT COUNT(*) FROM buckets").fetchone()[0] >= 100000:
                db.execute("DELETE FROM buckets WHERE updated < ?", (now - 60,))
                if db.execute("SELECT COUNT(*) FROM buckets").fetchone()[0] >= 100000:
                    return {"payload": {"allowed": False}}
            tokens = self.capacity if row is None else min(self.capacity, row[0] + max(0, now - row[1]) * self.capacity / 60)
            allowed = tokens >= 1
            db.execute("INSERT OR REPLACE INTO buckets VALUES (?,?,?,?)",
                       (issuer, subject, tokens - 1 if allowed else tokens, max(now, row[1]) if row else now))
            return {"payload": {"allowed": allowed}}


class PolicyClient:
    """Read a refreshed subject-bound invite on each decision. Errors deny."""

    def __init__(self, identity, invite_file, expected_peer_id, timeout=2):
        self.identity, self.invite_file = identity, Path(invite_file)
        self.expected_peer_id, self.timeout = expected_peer_id, timeout

    def __call__(self, context):
        try:
            token = self.invite_file.read_text(encoding="utf-8").strip()
            client = PeerClient(self.identity, task_scopes=SCOPES, expected_peer_id=self.expected_peer_id)
            result = client.ask(token, task="policy.decide", args=context, timeout=self.timeout)
            return result["type"] == "task.result" and result["payload"].get("allowed") is True
        except Exception:
            return False


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-policy")
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--clients", type=Path, required=True, help="JSON mapping peer IDs to permitted policy scopes")
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--invites-dir", type=Path, required=True)
    parser.add_argument("--admin", action="append", default=[])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--advertise-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18793)
    parser.add_argument("--requests-per-minute", type=int, default=120)
    args = parser.parse_args(argv)
    clients = json.loads(args.clients.read_text(encoding="utf-8"))
    if (not isinstance(clients, dict) or not clients or any(not HEX.fullmatch(k) or not isinstance(v, list)
        or not v or any(s not in SCOPES for s in v) for k, v in clients.items())
        or any(not HEX.fullmatch(a) or "policy.revoke" not in clients.get(a, []) for a in args.admin)
        or any("policy.revoke" in v and k not in args.admin for k, v in clients.items())):
        parser.error("invalid clients or admin configuration")
    identity = Identity.load(args.identity) if args.identity.exists() else Identity.generate()
    if not args.identity.exists():
        identity.save(args.identity)
    authority = PolicyAuthority(args.database, requests_per_minute=args.requests_per_minute, admins=args.admin)
    server = PeerServer(identity, host=args.host, port=args.port, task_scopes=SCOPES,
                        authorize=authority.authorize, on_task=authority.handle,
                        requests_per_minute=100000)
    stopped = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    try:
        server.start()
        rotation = time.monotonic() + 604800
        while not stopped.is_set():
            if time.monotonic() >= rotation:
                server.rotate_tls()
                rotation = time.monotonic() + 604800
            for peer, scopes in clients.items():
                token = server.invite(advertise_host=args.advertise_host, scopes=scopes,
                                      subject_peer_id=peer, ttl_seconds=3600)
                write_private_file(args.invites_dir / (peer + ".invite"), token + "\n")
            write_private_file(args.invites_dir / "server.json", json.dumps({"peer_id": identity.peer_id}))
            stopped.wait(1800)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
