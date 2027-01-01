"""Bounded two-peer ratchet check. Only fixed test messages are accepted."""
import argparse
import json
from pathlib import Path
import sys
import time

from cryptography.exceptions import InvalidTag

from latch.channel import Channel
from latch.ntfy_transport import NtfyTransport
from latch.ratchet import ACK, FORMAT, RatchetStore
from latch.secure_mail import open_envelope

PREFIX = "latch.peer-probe.v1"
ROUNDS = 2


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--store", choices=("ratchet", "ratchet-peer-probe"), default="ratchet-peer-probe")
    parser.add_argument("--local-ntfy-port", type=int, help="Loopback-only integration testing")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("offer")
    run = sub.add_parser("run")
    run.add_argument("--role", choices=("initiator", "responder"), required=True)
    run.add_argument("--session", help="Responder session ID from the offer")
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
        return
    if not 30 <= args.seconds <= 1500:
        parser.error("seconds must be between 30 and 1500")
    if args.role == "initiator":
        session = store.start(json.load(sys.stdin))
    else:
        if not args.session:
            parser.error("responder requires --session")
        session = args.session
    deadline = time.monotonic() + args.seconds
    sent, received, published = {}, set(), {}

    def send(round_number, kind):
        key = (round_number, kind)
        if key not in sent:
            env = store.send(session, f"{PREFIX}/{round_number}/{kind}")
            sent[key] = env["id"]

    if args.role == "initiator":
        send(1, "ping")
    while time.monotonic() < deadline:
        try:
            events = channel.transport.read_events(channel.config["topic"], channel.identity.peer_id,
                                                  {channel.peer["peer_id"]: channel.peer})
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
        except (OSError, ValueError):
            # Retry transient transport failures until the bounded deadline.
            time.sleep(5)
            continue

        for item in store.pending():
            if item["session"] != session:
                continue
            expected_kind = "pong" if args.role == "initiator" else "ping"
            matched = next((n for n in range(1, ROUNDS + 1)
                            if item["text"] == f"{PREFIX}/{n}/{expected_kind}"), None)
            if matched is None:
                raise ValueError("unexpected probe message")
            received.add(matched)
            if args.role == "responder":
                send(matched, "pong")
            elif matched < ROUNDS:
                send(matched + 1, "ping")
            store.complete(item["id"])

        for mid, envelope in store.receipt_queue():
            channel.transport.publish(channel.config["topic"], envelope, channel.public)
            store.receipt_published(mid)
        now = time.monotonic()
        for mid in sent.values():
            if store.status(mid)["receipt"] != "pending":
                continue
            last, attempts = published.get(mid, (0, 0))
            if attempts < 12 and (not last or now - last >= 60):
                channel.transport.publish(channel.config["topic"], store.envelope(mid), channel.public)
                published[mid] = (now, attempts + 1)
        if len(received) == ROUNDS and len(sent) == ROUNDS and all(
                store.status(mid)["receipt"] == "received" for mid in sent.values()):
            print(json.dumps({"status": "completed", "role": args.role, "session": session,
                              "received_rounds": sorted(received), "signed_acks": len(sent)}), flush=True)
            return
        time.sleep(5)
    print(json.dumps({"status": "timeout", "role": args.role, "session": session,
                      "received_rounds": sorted(received), "sent": len(sent)}), flush=True)
    raise SystemExit(1)


if __name__ == "__main__":
    main()
