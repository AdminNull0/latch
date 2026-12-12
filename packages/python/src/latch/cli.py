"""Minimal Latch CLI (v0.1)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .identity import Identity, create_invite, verify_invite
from .peer import PeerClient, PeerServer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="latch", description="Latch agent-to-agent P2P CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a local identity")
    p_init.add_argument("--path", default="identity.json")

    p_invite = sub.add_parser("invite", help="Create a signed invite (server must be running separately for live demos)")
    p_invite.add_argument("--identity", default="identity.json")
    p_invite.add_argument("--host", required=True)
    p_invite.add_argument("--port", type=int, required=True)
    p_invite.add_argument("--scope", action="append", default=["session.read"])

    p_verify = sub.add_parser("verify", help="Verify an invite token")
    p_verify.add_argument("token")

    p_serve = sub.add_parser("serve", help="Run a v1 TCP peer server")
    p_serve.add_argument("--identity", default="identity.json")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=18792)
    p_serve.add_argument("--advertise-host", default=None, help="Host written into invites")

    p_ask = sub.add_parser("ask", help="Ask a peer via invite")
    p_ask.add_argument("token")
    p_ask.add_argument("--identity", default="identity.json")
    p_ask.add_argument("--task", default="get_session_summary")

    args = parser.parse_args(argv)

    if args.cmd == "init":
        path = Path(args.path)
        if path.exists():
            print(f"identity already exists: {path}", file=sys.stderr)
            return 1
        ident = Identity.generate()
        ident.save(path)
        print(json.dumps({"peer_id": ident.peer_id, "path": str(path)}))
        return 0

    if args.cmd == "invite":
        ident = Identity.load(args.identity)
        token = create_invite(ident, host=args.host, port=args.port, scopes=args.scope)
        print(token)
        return 0

    if args.cmd == "verify":
        payload = verify_invite(args.token)
        print(json.dumps(payload, indent=2))
        return 0

    if args.cmd == "serve":
        path = Path(args.identity)
        ident = Identity.load(path) if path.exists() else Identity.generate()
        if not path.exists():
            ident.save(path)
        server = PeerServer(ident, host=args.host, port=args.port)
        host, port = server.start()
        advertise = args.advertise_host or (host if host != "0.0.0.0" else "127.0.0.1")
        token = server.invite(advertise_host=advertise)
        print(json.dumps({"peer_id": ident.peer_id, "listen": f"{host}:{port}", "invite": token}))
        sys.stdout.flush()
        try:
            while True:
                threading_sleep()
        except KeyboardInterrupt:
            server.stop()
        return 0

    if args.cmd == "ask":
        ident = Identity.load(args.identity) if Path(args.identity).exists() else Identity.generate()
        if not Path(args.identity).exists():
            ident.save(args.identity)
        result = PeerClient(ident).ask(args.token, task=args.task)
        print(json.dumps(result, indent=2))
        return 0

    return 2


def threading_sleep() -> None:
    import time

    time.sleep(3600)


if __name__ == "__main__":
    raise SystemExit(main())
