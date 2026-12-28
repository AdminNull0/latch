"""Run a bounded, pre-defined two-round conversation over Chunked Context."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chunked import (check_delivery, incoming_slot, load, make_session, publish, put,
                     queue, receive, slot_salt)
from peer import atomic_json, canonical, journal, require, write_new


class DeadlineReached(BaseException):
    pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--session", required=True, type=uuid.UUID)
    parser.add_argument("--role", required=True, choices=("initiator", "responder"))
    parser.add_argument("--bootstrap", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--lab-bootstrap", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(60 <= args.timeout <= 7200, "timeout must be between 60 and 7200 seconds")
    root = args.state.absolute()
    require(root.is_dir() and not root.is_symlink(), "invalid state directory")
    if os.name == "posix":
        require(not root.stat().st_mode & 0o077, "state directory must be private")
    private, identity, box, offer, peer = load(root, "chunks")
    session_id = str(args.session)
    marker = root / ("conversation-" + session_id + ".json")
    lock = root / "conversation-active.lock"
    with closing(journal(root)) as db:
        row = db.execute("SELECT state FROM outbound WHERE singleton=1").fetchone()
        require(not row or row[0] == "delivered", "outbound delivery is pending")
    write_new(lock, canonical({"session": session_id}))
    try:
        write_new(marker, canonical({"session": session_id, "role": args.role, "phase": "starting"}))
    except BaseException:
        lock.unlink()
        raise
    deadline = time.monotonic() + args.timeout

    def record(phase, **extra):
        event = {"session": session_id, "role": args.role, "phase": phase, **extra}
        atomic_json(marker, event)
        print(json.dumps(event), flush=True)

    def pause():
        if time.monotonic() >= deadline:
            raise DeadlineReached()
        time.sleep(min(10, max(0, deadline - time.monotonic())))

    def message(kind, number):
        return {"v": 1, "session": session_id, "kind": kind, "round": number}

    def republish_ack(ses, message_id):
        with closing(journal(root)) as db:
            row = db.execute("SELECT ack FROM inbox WHERE id=?", (message_id,)).fetchone()
            require(row, "missing local receipt")
            ack = json.loads(row[0])
        for attempt in range(3):
            try:
                put(ses, private, offer, "receipt", slot_salt("ack", incoming_slot(root)), ack)
                return
            except TimeoutError:
                if attempt == 2:
                    raise
                pause()

    def send_message(ses, directory, kind, number):
        path = directory / "out.json"
        path.write_bytes(canonical(message(kind, number)))
        queue(root, identity, peer, path)
        for attempt in range(3):
            try:
                result = publish(root, private, offer, ses, bool(args.lab_bootstrap))
                break
            except (TimeoutError, ValueError) as exc:
                if isinstance(exc, ValueError) and "DHT chunk publication incomplete" not in str(exc):
                    raise
                if attempt == 2:
                    raise
                pause()
        record("published", kind=kind, round=number, id=result["id"])
        while True:
            try:
                delivered = check_delivery(root, identity, box, peer, ses, wait_seconds=30)
                require(delivered["id"] == result["id"], "unexpected delivery receipt")
                record("delivered", kind=kind, round=number, id=result["id"])
                return
            except TimeoutError:
                pause()

    def receive_message(ses, directory, kind, number):
        path = directory / "in.json"
        failures = 0
        while True:
            try:
                result = receive(root, private, identity, box, peer, ses, path, wait_seconds=30)
                break
            except TimeoutError:
                pause()
            except ValueError as exc:
                if str(exc) != "DHT chunks unavailable" or failures >= 2:
                    raise
                failures += 1
                pause()
        require(result["status"] == "received", "unexpected duplicate")
        require(json.loads(path.read_text()) == message(kind, number), "unexpected conversation message")
        if result["receipt"] != "published":
            republish_ack(ses, result["id"])
        record("received", kind=kind, round=number, id=result["id"])
        path.unlink()

    def alarm_handler(signum, frame):
        raise DeadlineReached()

    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, alarm_handler)
        signal.alarm(args.timeout)
    try:
        record("connecting")
        ses = make_session(args.lab_bootstrap, args.bootstrap)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            directory = Path(tmp)
            for number in (1, 2):
                if args.role == "initiator":
                    send_message(ses, directory, "ping", number)
                    receive_message(ses, directory, "pong", number)
                else:
                    receive_message(ses, directory, "ping", number)
                    send_message(ses, directory, "pong", number)
        record("completed", rounds=2)
    except DeadlineReached:
        record("timed_out")
        raise SystemExit(1) from None
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        record("failed", error=type(exc).__name__)
        raise SystemExit(1) from None
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
        lock.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
