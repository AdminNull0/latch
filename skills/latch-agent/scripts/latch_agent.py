"""Call a scoped Latch peer without exposing invite contents in arguments."""

import argparse
import json
from pathlib import Path
import re
import sys
import uuid

from latch import Identity, PeerClient, verify_invite
from latch.mailbox import SCOPES, valid_peer

TASKS = {"get_session_summary": "session.read", "tool.echo": "tool.echo", **SCOPES}
WRITES = {"mail.send", "mail.ack"}


def emit(value):
    print(json.dumps(value, ensure_ascii=True, allow_nan=False), flush=True)


def valid_args(task, args):
    if not isinstance(args, dict):
        return False
    if task == "get_session_summary":
        return not args
    if task == "tool.echo":
        return True
    if task == "mail.list":
        return (not set(args) - {"after", "limit"}
                and type(args.get("after", 0)) is int and 0 <= args.get("after", 0) < 2**63
                and type(args.get("limit", 50)) is int and 1 <= args.get("limit", 50) <= 100)
    if task in ("mail.read", "mail.ack"):
        return set(args) == {"id"} and type(args["id"]) is int and 1 <= args["id"] < 2**63
    if task == "mail.send":
        if (set(args) != {"to", "body", "key"} or not valid_peer(args["to"])
                or not isinstance(args["body"], str) or not 1 <= len(args["body"].encode("utf-8")) <= 4096):
            return False
        try:
            return isinstance(args["key"], str) and str(uuid.UUID(args["key"])) == args["key"]
        except ValueError:
            return False
    return False


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-agent")
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--invite-file", required=True, type=Path)
    parser.add_argument("--expected-peer-id", required=True)
    parser.add_argument("--task", required=True, choices=sorted(TASKS))
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--allow-write", action="store_true")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{64}", args.expected_peer_id) or not 1 <= args.timeout <= 30:
        emit({"type": "error", "error": "invalid_configuration"})
        return 2
    if args.task in WRITES and not args.allow_write:
        emit({"type": "error", "error": "write_authorization_required"})
        return 3
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError()
        values = json.loads(raw or b"{}", parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not valid_args(args.task, values):
            raise ValueError()
    except (ValueError, UnicodeError, RecursionError):
        emit({"type": "error", "error": "invalid_arguments"})
        return 2
    try:
        identity = Identity.load(args.identity)
        with args.invite_file.open(encoding="ascii") as stream:
            token = stream.read(65537).strip()
        invite = verify_invite(token, required_scope=TASKS[args.task])
        if invite["peer_id"] != args.expected_peer_id or invite.get("subject_peer_id") != identity.peer_id:
            emit({"type": "error", "error": "peer_mismatch"})
            return 3
        client = PeerClient(identity, task_scopes=TASKS, expected_peer_id=args.expected_peer_id)
        result = client.ask(token, task=args.task, args=values, timeout=args.timeout)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        emit({"type": "error", "error": "peer_unavailable_or_invite_invalid"})
        return 2
    if result["type"] != "task.result":
        emit({"type": "error", "error": "task_denied"})
        return 3
    emit({"type": "task.result", "payload": result["payload"]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
