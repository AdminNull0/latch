"""Measure doubling-size encrypted Chunked Context round trips on a private DHT.

Run only in an isolated container. Stop at the first transport limit or failure.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import tempfile
import time

from chunked import MAX_BYTES, check_delivery, publish, queue, receive
from dht_smoke import bootstrap, session
from peer import initialize, load, make_session, write_new
from latch.secure_mail import canonical


class RunDeadline(BaseException):
    pass


def emit(**event):
    print(json.dumps(event, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", type=int, default=50)
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    if not 1 <= args.steps <= 50 or not 60 <= args.timeout <= 7200:
        parser.error("steps must be 1..50 and timeout 60..7200 seconds")

    def alarm(signum, frame):
        raise RunDeadline()

    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(args.timeout)
    nodes = [session() for _ in range(4)]
    completed = 0
    stage = "bootstrap"
    size = 1
    try:
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000})
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            states = [root / "a", root / "b"]
            offers = [initialize(p, "chunks") for p in states]
            for index, state in enumerate(states):
                other = offers[1 - index]
                write_new(state / "peer.json", canonical({"offer": other,
                          "expected": other["descriptor"]["peer_id"]}))
            identities = [load(p, "chunks") for p in states]
            transports = [make_session(address) for _ in states]
            emit(phase="started", planned_steps=args.steps, max_payload_bytes=MAX_BYTES,
                 planned_last_bytes=1 << (args.steps - 1), network="private_loopback")
            for step in range(args.steps):
                size = 1 << step
                if size > MAX_BYTES:
                    # Exercise the real queue's size check without allocating a huge payload.
                    oversized = root / "oversized.bin"
                    with oversized.open("wb") as file:
                        file.truncate(MAX_BYTES + 1)
                    try:
                        queue(states[0], identities[0][1], identities[0][4], oversized)
                    except ValueError as exc:
                        if str(exc) != "file must be 1 byte to 64 KiB":
                            raise
                    else:
                        raise AssertionError("oversized input accepted")
                    emit(phase="limit", step=step + 1, requested_bytes=size,
                         max_payload_bytes=MAX_BYTES, reason="transport_size_limit",
                         rejection_test_bytes=MAX_BYTES + 1, completed_round_trips=completed)
                    return
                stage = "ping"
                payload = os.urandom(size)
                source = root / f"source-{step}"
                source.write_bytes(payload)
                timings = {}
                round_start = time.monotonic()
                message_file = source
                for sender, receiver, label in ((0, 1, "ping"), (1, 0, "pong")):
                    stage = label
                    private, identity, box, offer, peer = identities[sender]
                    rp, ri, rb, _, rpeer = identities[receiver]
                    start = time.monotonic()
                    queue(states[sender], identity, peer, message_file)
                    sent = publish(states[sender], private, offer, transports[sender], lab=True)
                    sent_at = time.monotonic()
                    output = root / f"{label}-{step}"
                    received = receive(states[receiver], rp, ri, rb, rpeer, transports[receiver], output)
                    received_at = time.monotonic()
                    if received["id"] != sent["id"] or received["receipt"] != "published" or output.read_bytes() != payload:
                        raise ValueError("payload or receipt mismatch")
                    checked = check_delivery(states[sender], identity, box, peer, transports[sender])
                    if checked["status"] != "delivered":
                        raise ValueError("signed receipt not verified")
                    message_file = output  # The pong echoes the bytes actually received in the ping.
                    timings[label] = {"send_s": round(sent_at - start, 3),
                                      "receive_s": round(received_at - sent_at, 3),
                                      "receipt_s": round(time.monotonic() - received_at, 3),
                                      "items": sent["items"]}
                completed += 1
                emit(phase="round_trip", step=step + 1, bytes=size,
                     seconds=round(time.monotonic() - round_start, 3), timings=timings,
                     sha256=hashlib.sha256(payload).hexdigest(), receipts="verified")
            emit(phase="completed", completed_round_trips=completed)
    except RunDeadline:
        emit(phase="stopped", reason="run_timeout", stage=stage, bytes=size, completed_round_trips=completed)
        raise SystemExit(1) from None
    except Exception as exc:
        emit(phase="failed", stage=stage, bytes=size, error=type(exc).__name__,
             detail=str(exc), completed_round_trips=completed)
        raise SystemExit(1) from None
    finally:
        signal.alarm(0)
        nodes.clear()


if __name__ == "__main__":
    main()
