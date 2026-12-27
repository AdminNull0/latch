"""A2A task CLI. JSON is read from stdin; private keys never go to stdout."""
import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .identity import Identity
from .ntfy_transport import NtfyTransport
from .secure_mail import descriptor, verify_descriptor
from .tasks import prepare_task, read_task, prepare_result, read_result


def main(argv=None):
    p = argparse.ArgumentParser(prog="latch-task")
    p.add_argument("command", choices=["keygen", "describe", "prepare", "read", "result", "check", "publish", "poll", "status"])
    p.add_argument("--dir", required=True, type=Path, help="Private identity directory")
    p.add_argument("--peer", type=Path, help="Pinned public descriptor file")
    p.add_argument("--peer-id", help="Expected peer ID from a trusted channel")
    p.add_argument("--original", type=Path, help="Original sealed task for check")
    p.add_argument("--origin", help="Explicit trusted ntfy HTTPS origin")
    p.add_argument("--topic")
    p.add_argument("--store", type=Path)
    p.add_argument("--task-id")
    args = p.parse_args(argv)
    try:
        if args.command == "keygen":
            args.dir.mkdir(mode=0o700, parents=True, exist_ok=False)
            identity, box = Identity.generate(), X25519PrivateKey.generate()
            identity.save(args.dir / "identity.json")
            pem = box.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
            fd = os.open(args.dir / "box.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(pem)
            output = descriptor(identity, box)
        else:
            identity = Identity.load(args.dir / "identity.json")
            box = serialization.load_pem_private_key((args.dir / "box.pem").read_bytes(), password=None)
            if not isinstance(box, X25519PrivateKey):
                raise ValueError("invalid box key")
            own = descriptor(identity, box)
            if args.command == "describe":
                output = own
            elif args.command == "status":
                from .task_runtime import read_task_status
                if not args.store or not args.store.is_file() or not args.task_id:
                    raise ValueError("existing store and task ID required")
                output = read_task_status(args.store, args.task_id, identity, box)
            else:
                if args.command != "publish":
                    if not args.peer or not args.peer_id:
                        raise ValueError("pinned peer required")
                    peer = verify_descriptor(json.loads(args.peer.read_text(encoding="utf-8")), args.peer_id)
                if args.command in ("publish", "poll"):
                    if not args.origin or not args.topic:
                        raise ValueError("explicit origin and topic required")
                    transport = NtfyTransport(args.origin)
                if args.command != "poll":
                    data = sys.stdin.buffer.read(65537)
                    if len(data) > 65536:
                        raise ValueError("input too large")
                    value = json.loads(data)
                if args.command == "prepare":
                    output = prepare_task(identity, peer, args.peer_id, value["action"], value["arguments"])
                elif args.command == "read":
                    output = read_task(value, peer, identity, box)
                elif args.command == "result":
                    output = prepare_result(identity, peer, value["task_id"], status=value["status"], result=value["result"])
                elif args.command == "check":
                    if not args.original:
                        raise ValueError("original task required")
                    output = read_result(value, peer, identity, box, json.loads(args.original.read_text(encoding="utf-8")))
                elif args.command == "publish":
                    output = {"event_id": transport.publish(args.topic, value, own)}
                else:
                    output = transport.read_envelopes(args.topic, identity.peer_id, {args.peer_id: peer})
        print(json.dumps(output, ensure_ascii=True, separators=(",", ":")))
        return 0
    except (ValueError, KeyError, TypeError, OSError, InvalidTag, sqlite3.Error):
        print("Latch task command failed. Check configuration and input.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
