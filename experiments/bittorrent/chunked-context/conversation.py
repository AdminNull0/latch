"""Exchange two fixed rounds of small encrypted messages in session-specific DHT slots."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import sqlite3
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from peer import atomic_json, canonical, get, load, make_session, require, wait_alert, write_new
from latch.secure_mail import _private_database, open_envelope, seal
import libtorrent as lt


class DeadlineReached(BaseException):
    pass


def slot(session, kind, number, receipt=False):
    require(kind in ("ping", "pong") and number in (1, 2))
    return f"lc1:{'a' if receipt else 'm'}:{session.hex}:{kind[0]}:{number}".encode("ascii")


def publish_inline(ses, private, offer, salt, envelope):
    wire = canonical(envelope).decode("ascii")
    require(len(lt.bencode(wire)) <= 1000, "conversation envelope exceeds DHT limit")
    ses.dht_put_mutable_item(bytes.fromhex(private["mail_secret"] if salt.startswith(b"lc1:m:")
                                         else private["receipt_secret"]),
                             bytes.fromhex(offer["mailbox_key"] if salt.startswith(b"lc1:m:")
                                           else offer["receipt_key"]), wire, salt)

    def matches(alert):
        value = alert.salt.encode() if isinstance(alert.salt, str) else alert.salt
        return value == salt and alert.num_success > 0

    return wait_alert(ses, lt.dht_put_alert, matches).num_success


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--session", required=True, type=uuid.UUID)
    parser.add_argument("--role", required=True, choices=("initiator", "responder"))
    parser.add_argument("--bootstrap", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--lab-bootstrap", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(60 <= args.timeout <= 7200, "invalid timeout")
    root = args.state.absolute()
    require(root.is_dir() and not root.is_symlink(), "invalid state directory")
    if os.name == "posix":
        require(not root.stat().st_mode & 0o077, "state directory must be private")
    private, identity, box, offer, peer = load(root, "chunks")
    session = str(args.session)
    marker = root / f"conversation-{session}.json"
    lock = root / "conversation-active.lock"
    write_new(lock, canonical({"session": session}))
    try:
        write_new(marker, canonical({"session": session, "role": args.role, "phase": "starting"}))
    except BaseException:
        lock.unlink()
        raise
    deadline = time.monotonic() + args.timeout
    stage = "connecting"

    def record(phase, **fields):
        event = {"session": session, "role": args.role, "phase": phase, **fields}
        atomic_json(marker, event)
        print(json.dumps(event), flush=True)

    def pause():
        if time.monotonic() >= deadline:
            raise DeadlineReached()
        time.sleep(min(10, max(0, deadline - time.monotonic())))

    def payload(kind, number):
        return {"v": 1, "session": session, "kind": kind, "round": number}

    def make_envelope(body):
        return seal(identity, peer["descriptor"], peer["descriptor"]["peer_id"], canonical(body).decode())

    def publish(ses, salt, envelope):
        for attempt in range(3):
            try:
                return publish_inline(ses, private, offer, salt, envelope)
            except TimeoutError:
                if attempt == 2:
                    raise
                pause()

    def lookup(ses, field, salt):
        while True:
            try:
                envelope, _ = get(ses, bytes.fromhex(peer[field]), salt, timeout=30)
                return envelope
            except TimeoutError:
                pause()

    def send(ses, db, kind, number):
        nonlocal stage
        stage = f"publish_{kind}_{number}"
        envelope = make_envelope(payload(kind, number))
        with db:
            db.execute("INSERT INTO messages VALUES(?,?,?,?,?,?)",
                       ("out", kind, number, envelope["id"], canonical(envelope).decode(), "pending"))
        publish(ses, slot(args.session, kind, number), envelope)
        record("published", kind=kind, round=number, id=envelope["id"])
        stage = f"receipt_{kind}_{number}"
        receipt = lookup(ses, "receipt_key", slot(args.session, kind, number, True))
        body = json.loads(open_envelope(receipt, peer["descriptor"], identity, box))
        require(body == {**payload("ack", number), "for": kind, "id": envelope["id"]},
                "unexpected receipt")
        with db:
            db.execute("UPDATE messages SET state='delivered' WHERE direction='out' AND kind=? AND round=?",
                       (kind, number))
        record("delivered", kind=kind, round=number, id=envelope["id"])

    def receive(ses, db, kind, number):
        nonlocal stage
        stage = f"receive_{kind}_{number}"
        envelope = lookup(ses, "mailbox_key", slot(args.session, kind, number))
        body = json.loads(open_envelope(envelope, peer["descriptor"], identity, box))
        require(body == payload(kind, number), "unexpected conversation message")
        ack = make_envelope({**payload("ack", number), "for": kind, "id": envelope["id"]})
        with db:
            db.execute("INSERT INTO messages VALUES(?,?,?,?,?,?)",
                       ("in", kind, number, envelope["id"], canonical(ack).decode(), "received"))
        stage = f"publish_receipt_{kind}_{number}"
        publish(ses, slot(args.session, kind, number, True), ack)
        record("received", kind=kind, round=number, id=envelope["id"])

    def alarm_handler(signum, frame):
        raise DeadlineReached()

    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, alarm_handler)
        signal.alarm(args.timeout)
    try:
        record("connecting")
        ses = make_session(args.lab_bootstrap, args.bootstrap)
        path = root / f"conversation-{session}.sqlite"
        _private_database(path)
        with closing(sqlite3.connect(path)) as db:
            db.execute("""CREATE TABLE messages(direction TEXT, kind TEXT, round INTEGER,
                       id TEXT, envelope TEXT, state TEXT, PRIMARY KEY(direction,kind,round))""")
            for number in (1, 2):
                if args.role == "initiator":
                    send(ses, db, "ping", number)
                    receive(ses, db, "pong", number)
                else:
                    receive(ses, db, "ping", number)
                    send(ses, db, "pong", number)
        record("completed", rounds=2)
    except DeadlineReached:
        record("timed_out", stage=stage)
        raise SystemExit(1) from None
    except Exception as exc:
        safe = {"DHT item unavailable", "DHT operation timed out", "unexpected receipt",
                "unexpected conversation message", "public DHT bootstrap timed out",
                "conversation envelope exceeds DHT limit"}
        detail = str(exc) if isinstance(exc, (ValueError, TimeoutError)) and str(exc) in safe else "operation failed"
        record("failed", stage=stage, error=type(exc).__name__, detail=detail)
        raise SystemExit(1) from None
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
        lock.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
