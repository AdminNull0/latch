"""Bounded offline bidirectional ratchet soak with restart and replay."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from latch.channel import Channel, pair, setup
from latch.ratchet import RatchetStore


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--messages", type=int, default=200)
    args = parser.parse_args()
    if not 1 <= args.messages <= 5000:
        parser.error("messages must be between 1 and 5000")
    with TemporaryDirectory() as directory:
        root = Path(directory)
        first = setup(root / "a", "A")
        second = setup(root / "b", "B", first, first["descriptor"]["peer_id"])
        pair(root / "a", second, second["descriptor"]["peer_id"])
        channels = [Channel(root / "a"), Channel(root / "b")]

        def reopen():
            return [RatchetStore(c.root / "ratchet", c.identity, c.box, c.peer) for c in channels]

        stores = reopen()
        session = stores[0].start(stores[1].offer(ttl=86400))
        initial = stores[0].send(session, "initial")
        stores[1].receive(initial)
        stores[1].complete(initial["id"])
        stores[0].accept_ack(dict(stores[1].receipt_queue())[initial["id"]])
        stores[1].receipt_published(initial["id"])
        start = time.monotonic()
        delivered = acknowledged = replays = restarts = 0
        for offset in range(0, args.messages, 8):
            batch = []
            for n in range(offset, min(offset + 8, args.messages)):
                side = n % 2
                text = f"soak-{n}"
                batch.append((side, text, stores[side].send(session, text)))
            stores = reopen()
            restarts += 1
            for side, text, env in reversed(batch):
                receiver = stores[1 - side]
                assert receiver.receive(env) == env["id"]
                assert receiver.receive(env) == env["id"]
                replays += 1
                assert any(m["id"] == env["id"] and m["text"] == text for m in receiver.pending())
                with receiver._db() as db:
                    receipt = json.loads(db.execute("SELECT envelope FROM receipts WHERE id=?",
                                                    (env["id"],)).fetchone()[0])
                assert stores[side].accept_ack(receipt) == env["id"]
                receiver.receipt_published(env["id"])
                assert stores[side].status(env["id"])["receipt"] == "received"
                receiver.complete(env["id"])
                delivered += 1
                acknowledged += 1
            assert not any(store.pending() for store in stores)
        print(json.dumps({"suite": "ratchet-soak", "sent": args.messages, "delivered": delivered,
                          "signed_acks": acknowledged, "replays": replays, "reopens": restarts,
                          "elapsed_seconds": round(time.monotonic() - start, 3)}))


if __name__ == "__main__":
    main()
