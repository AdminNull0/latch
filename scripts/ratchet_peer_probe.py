"""Bounded two-peer ratchet check with durable progress and transport backoff."""
import argparse
from contextlib import closing, contextmanager
from email.utils import parsedate_to_datetime
import json
import sqlite3
import ssl
import sys
import time
import urllib.error

from cryptography.exceptions import InvalidTag

from latch.channel import Channel
from latch.ntfy_transport import NtfyTransport
from latch.ratchet import ACK, FORMAT, RatchetStore
from latch.secure_mail import _private_database, open_envelope

PREFIX = "latch.peer-probe.v1"
ROUNDS = 2


def event(**fields):
    print(json.dumps(fields), flush=True)


def retry_delay(header, failures, now=None):
    now = time.time() if now is None else now
    if header:
        try:
            delay = int(header)
        except (ValueError, TypeError):
            try:
                delay = int(parsedate_to_datetime(header).timestamp() - now) + 1
            except (ValueError, TypeError, OverflowError):
                delay = 0
        if delay > 0:
            return min(delay, 86400)
    return min(60 * 2 ** min(max(failures - 1, 0), 6), 3600)


@contextmanager
def exclusive_probe(store):
    path = store.root / "probe-lock.sqlite"
    _private_database(path)
    with closing(sqlite3.connect(path, timeout=0)) as lock:
        lock.execute("BEGIN EXCLUSIVE")
        try:
            yield
        finally:
            lock.rollback()


class Journal:
    def __init__(self, store, session, role):
        self.store, self.session = store, session
        with store._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS probe_runs (session TEXT PRIMARY KEY, role TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS probe_received (
                    session TEXT, round INTEGER, mid TEXT NOT NULL, PRIMARY KEY(session, round));
                CREATE TABLE IF NOT EXISTS probe_sent (
                    session TEXT, round INTEGER, kind TEXT, mid TEXT, baseline INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY(session, round, kind));
                CREATE TABLE IF NOT EXISTS probe_backoff (
                    direction TEXT PRIMARY KEY, until REAL NOT NULL, failures INTEGER NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM sessions WHERE id=?", (session,)).fetchone():
                raise ValueError("unknown probe session")
            db.execute("INSERT OR IGNORE INTO probe_runs VALUES(?,?)", (session, role))
            if db.execute("SELECT role FROM probe_runs WHERE session=?", (session,)).fetchone()[0] != role:
                raise ValueError("probe role mismatch")

    def received(self, number, mid):
        with self.store._db() as db:
            db.execute("INSERT OR IGNORE INTO probe_received VALUES(?,?,?)", (self.session, number, mid))
            if db.execute("SELECT mid FROM probe_received WHERE session=? AND round=?",
                          (self.session, number)).fetchone()[0] != mid:
                raise ValueError("conflicting probe round")

    def send(self, number, kind):
        # Persist intent before advancing the ratchet. On restart, recover the
        # single outbox row created after this intent instead of encrypting again.
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            baseline = db.execute("SELECT coalesce(max(rowid),0) FROM outbox").fetchone()[0]
            db.execute("INSERT OR IGNORE INTO probe_sent(session,round,kind,baseline) VALUES(?,?,?,?)",
                       (self.session, number, kind, baseline))
            row = db.execute("SELECT mid,baseline FROM probe_sent WHERE session=? AND round=? AND kind=?",
                             (self.session, number, kind)).fetchone()
            if row["mid"]:
                return row["mid"]
            candidates = db.execute("SELECT id FROM outbox WHERE rowid>? AND session=?",
                                    (row["baseline"], self.session)).fetchall()
        if len(candidates) > 1:
            raise ValueError("ambiguous probe send")
        mid = candidates[0]["id"] if candidates else self.store.send(
            self.session, f"{PREFIX}/{number}/{kind}")["id"]
        with self.store._db() as db:
            db.execute("UPDATE probe_sent SET mid=? WHERE session=? AND round=? AND kind=?",
                       (mid, self.session, number, kind))
        return mid

    def received_rows(self):
        with self.store._db() as db:
            return [(r["round"], r["mid"]) for r in db.execute(
                "SELECT round,mid FROM probe_received WHERE session=? ORDER BY round", (self.session,))]

    def sent_rows(self):
        with self.store._db() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM probe_sent WHERE session=? AND mid IS NOT NULL ORDER BY round", (self.session,))]

    def receipts(self):
        with self.store._db() as db:
            return [(r["id"], json.loads(r["envelope"])) for r in db.execute(
                "SELECT r.id,r.envelope FROM receipts r JOIN probe_received p ON p.mid=r.id "
                "WHERE p.session=? AND r.attempts<12 AND r.due<=? ORDER BY p.round",
                (self.session, int(time.time())))]

    def receipts_sent(self):
        with self.store._db() as db:
            return not db.execute(
                "SELECT 1 FROM probe_received p LEFT JOIN receipts r ON r.id=p.mid "
                "WHERE p.session=? AND (r.id IS NULL OR r.attempts=0) LIMIT 1", (self.session,)).fetchone()

    def published(self, mid, attempts):
        with self.store._db() as db:
            db.execute("UPDATE probe_sent SET attempts=?,due=? WHERE session=? AND mid=?",
                       (attempts + 1, time.time() + 60, self.session, mid))

    def ready(self, direction):
        with self.store._db() as db:
            row = db.execute("SELECT until FROM probe_backoff WHERE direction=?", (direction,)).fetchone()
            return not row or row["until"] <= time.time()

    def success(self, direction):
        with self.store._db() as db:
            db.execute("DELETE FROM probe_backoff WHERE direction=?", (direction,))

    def failure(self, direction, header, code):
        with self.store._db() as db:
            row = db.execute("SELECT failures FROM probe_backoff WHERE direction=?", (direction,)).fetchone()
            failures = (row["failures"] if row else 0) + 1
            delay = retry_delay(header, failures)
            db.execute("INSERT OR REPLACE INTO probe_backoff VALUES(?,?,?)",
                       (direction, time.time() + delay, failures))
        event(event="transport_backoff", direction=direction, http_status=code, retry_seconds=delay)


def run_probe(channel, store, session, role, seconds, interval):
    with exclusive_probe(store):
        journal = Journal(store, session, role)
        deadline = time.monotonic() + seconds
        event(event="started", session=session, role=role)

        def transport(direction, operation):
            if not journal.ready(direction):
                return False, None
            try:
                result = operation()
            except urllib.error.HTTPError as exc:
                if exc.code == 429 or 500 <= exc.code < 600:
                    journal.failure(direction, exc.headers.get("Retry-After"), exc.code)
                    return False, None
                raise RuntimeError(f"transport denied HTTP {exc.code}") from None
            except (ssl.SSLError, urllib.error.URLError) as exc:
                if isinstance(exc, ssl.SSLError) or isinstance(getattr(exc, "reason", None), ssl.SSLError):
                    raise RuntimeError("transport TLS verification failed") from None
                journal.failure(direction, None, None)
                return False, None
            except OSError:
                journal.failure(direction, None, None)
                return False, None
            journal.success(direction)
            return True, result

        def publish(envelope):
            return transport("publish", lambda: channel.transport.publish(
                channel.config["topic"], envelope, channel.public))[0]

        while time.monotonic() < deadline:
            ok, events = transport("read", lambda: channel.transport.read_events(
                channel.config["topic"], channel.identity.peer_id, {channel.peer["peer_id"]: channel.peer}))
            if ok:
                for _, envelope in events:
                    try:
                        packet = json.loads(open_envelope(envelope, channel.peer, channel.identity, channel.box))
                        if not isinstance(packet, dict):
                            continue
                        if packet.get("type") == ACK:
                            store.accept_ack(envelope)
                        elif packet.get("type") == FORMAT and packet.get("session") == session:
                            store.receive(envelope)
                    except (ValueError, TypeError, KeyError, InvalidTag):
                        continue

            for item in store.pending():
                if item["session"] != session:
                    continue
                kind = "pong" if role == "initiator" else "ping"
                number = next((n for n in range(1, ROUNDS + 1)
                               if item["text"] == f"{PREFIX}/{n}/{kind}"), None)
                if number is None:
                    raise ValueError("unexpected probe message")
                journal.received(number, item["id"])
                store.complete(item["id"])

            received = journal.received_rows()
            if role == "initiator":
                journal.send(1, "ping")
                for number, _ in received:
                    if number < ROUNDS:
                        journal.send(number + 1, "ping")
            else:
                for number, _ in received:
                    journal.send(number, "pong")

            for mid, envelope in journal.receipts():
                if not publish(envelope):
                    break
                store.receipt_published(mid)
            sent = journal.sent_rows()
            for row in sent:
                if store.status(row["mid"])["receipt"] != "pending":
                    continue
                if row["attempts"] < 12 and row["due"] <= time.time():
                    if not publish(store.envelope(row["mid"])):
                        break
                    journal.published(row["mid"], row["attempts"])
            if (len(received) == ROUNDS and len(sent) == ROUNDS and journal.receipts_sent()
                    and all(store.status(r["mid"])["receipt"] == "received" for r in sent)):
                event(status="completed", role=role, session=session,
                      received_rounds=[n for n, _ in received], signed_acks=len(sent))
                return 0
            time.sleep(min(interval, max(0, deadline - time.monotonic())))
        event(status="timeout", role=role, session=session,
              received_rounds=[n for n, _ in journal.received_rows()], sent=len(journal.sent_rows()))
        return 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--store", choices=("ratchet", "ratchet-peer-probe"), default="ratchet-peer-probe")
    parser.add_argument("--local-ntfy-port", type=int, help="Loopback-only integration testing")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("offer")
    run = sub.add_parser("run")
    run.add_argument("--role", choices=("initiator", "responder"), required=True)
    run.add_argument("--session", help="Existing session ID for responder or initiator resume")
    run.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    channel = Channel(args.state)
    if args.local_ntfy_port is not None:
        if not 1 <= args.local_ntfy_port <= 65535 or (channel.root / "privacy.json").exists():
            parser.error("invalid local test transport")
        channel.transport = NtfyTransport(f"http://127.0.0.1:{args.local_ntfy_port}", allow_local_http=True)
    if not channel.peer:
        parser.error("a pinned peer is required")
    store = RatchetStore(channel.root / args.store, channel.identity, channel.box, channel.peer)
    if args.command == "offer":
        print(json.dumps(store.offer(ttl=1800)), flush=True)
        return 0
    if not 30 <= args.seconds <= 1500:
        parser.error("seconds must be between 30 and 1500")
    if args.role == "initiator" and not args.session:
        session = store.start(json.load(sys.stdin))
    elif args.session:
        session = args.session
    else:
        parser.error("responder requires --session")
    return run_probe(channel, store, session, args.role, args.seconds,
                     1 if args.local_ntfy_port else 15)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
        event(status="failed", error=type(exc).__name__)
        raise SystemExit(1) from None
