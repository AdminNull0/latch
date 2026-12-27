"""Minimal Latch CLI (v0.1)."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from pathlib import Path

from .identity import Identity, create_invite, verify_invite
from .peer import PeerClient, PeerServer
from .privatefile import write_private_file
from .security import RevocationStore, invite_fingerprint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="latch", description="Latch agent-to-agent P2P CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a local identity")
    p_init.add_argument("--path", default="identity.json")

    p_invite = sub.add_parser("invite", help="Create a signed invite (server must be running separately for live demos)")
    p_invite.add_argument("--identity", default="identity.json")
    p_invite.add_argument("--host", required=True)
    p_invite.add_argument("--port", type=int, required=True)
    p_invite.add_argument("--scope", action="append", default=None)
    p_invite.add_argument("--tls-cert", type=Path, help="Server certificate PEM used by the live peer")
    p_invite.add_argument("--subject", help="Restrict invite to this client peer ID")

    p_verify = sub.add_parser("verify", help="Verify an invite token")
    p_verify.add_argument("token")

    p_revoke = sub.add_parser("revoke", help="Revoke an invite in an existing local database")
    p_revoke.add_argument("--db", type=Path, required=True)
    p_revoke.add_argument("--token", default="-", help="Invite or - to read from stdin")

    p_serve = sub.add_parser("serve", help="Run a v1 TCP peer server")
    p_serve.add_argument("--identity", default="identity.json")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=18792)
    p_serve.add_argument("--advertise-host", default=None, help="Host written into invites")
    p_serve.add_argument("--scope", action="append", default=None, help="Invite scope (repeatable)")
    p_serve.add_argument("--ttl", type=int, default=3600, help="Invite TTL seconds")
    transport = p_serve.add_mutually_exclusive_group()
    transport.add_argument("--tls", action="store_true", help="Use TLS 1.3 (default)")
    transport.add_argument("--insecure-local", action="store_true", help="Allow cleartext on loopback only")
    p_serve.add_argument("--subject", help="Restrict invite to this client peer ID")
    p_serve.add_argument("--allow-bearer", action="store_true", help="Permit transferable invites")
    p_serve.add_argument("--revocation-db", help="Path to an operator-protected SQLite revocation database")
    p_serve.add_argument("--invite-file", type=Path, default=Path("server.invite"), help="Private, refreshed invite file")
    p_serve.add_argument("--tls-rotate-seconds", type=int, default=604800)

    p_ask = sub.add_parser("ask", help="Ask a peer via invite")
    p_ask.add_argument("token")
    p_ask.add_argument("--identity", default="identity.json")
    p_ask.add_argument("--expected-peer-id", help="Pin the server identity obtained through a trusted channel")
    p_ask.add_argument("--task", default="get_session_summary")
    ask_transport = p_ask.add_mutually_exclusive_group()
    ask_transport.add_argument("--tls", action="store_true", help="Use TLS 1.3 client (default)")
    ask_transport.add_argument("--insecure-local", action="store_true", help="Allow cleartext on loopback only")
    p_ask.add_argument("--arg", action="append", default=[], help="task arg key=value (repeatable)")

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
        if not args.tls_cert:
            parser.error("invite requires --tls-cert from the live server")
        if not args.subject:
            parser.error("invite requires --subject")
        token = create_invite(ident, host=args.host, port=args.port, scopes=args.scope,
                              tls_cert=args.tls_cert.read_text(encoding="ascii"), subject_peer_id=args.subject)
        print(token)
        return 0

    if args.cmd == "verify":
        payload = verify_invite(args.token)
        print(json.dumps(payload, indent=2))
        return 0

    if args.cmd == "revoke":
        if not args.db.is_file():
            parser.error("revocation database does not exist")
        token = sys.stdin.read().strip() if args.token == "-" else args.token
        verify_invite(token, now=0)
        RevocationStore(args.db).revoke(invite_fingerprint(token))
        print(json.dumps({"status": "revoked"}))
        return 0

    if args.cmd == "serve":
        if not args.subject and not args.allow_bearer:
            parser.error("serve requires --subject or explicit --allow-bearer")
        if not 60 <= args.ttl <= 86400 or not 60 <= args.tls_rotate_seconds <= 1209600:
            parser.error("invalid TTL or TLS rotation interval")
        path = Path(args.identity)
        ident = Identity.load(path) if path.exists() else Identity.generate()
        if not path.exists():
            ident.save(path)
        server = PeerServer(ident, host=args.host, port=args.port, encrypted=not args.insecure_local,
                            allow_bearer_invites=args.allow_bearer, revocation_db=args.revocation_db)
        host, port = server.start()
        advertise = args.advertise_host or (host if host != "0.0.0.0" else "127.0.0.1")
        scopes = args.scope or ["session.read"]
        def refresh_invite():
            token = server.invite(advertise_host=advertise, scopes=scopes, ttl_seconds=args.ttl, subject_peer_id=args.subject)
            write_private_file(args.invite_file, token + "\n")
        refresh_invite()
        metadata = {
                    "peer_id": ident.peer_id,
                    "listen": f"{host}:{port}",
                    "scopes": scopes,
                    "ttl_seconds": args.ttl,
                    "transport": "tcp-clear" if args.insecure_local else "tls1.3",
                }
        metadata["invite_file"] = str(args.invite_file)
        print(json.dumps(metadata))
        sys.stdout.flush()
        stopped = threading.Event()
        previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        try:
            rotation = time.monotonic() + args.tls_rotate_seconds
            while not stopped.wait(min(args.ttl / 2, max(0, rotation - time.monotonic()))):
                if time.monotonic() >= rotation:
                    if not args.insecure_local:
                        server.rotate_tls()
                    rotation = time.monotonic() + args.tls_rotate_seconds
                refresh_invite()
        except KeyboardInterrupt:
            pass
        finally:
            signal.signal(signal.SIGTERM, previous)
            server.stop()
        return 0

    if args.cmd == "ask":
        ident = Identity.load(args.identity) if Path(args.identity).exists() else Identity.generate()
        if not Path(args.identity).exists():
            ident.save(args.identity)
        task_args: dict = {}
        for item in args.arg:
            if "=" not in item:
                print(f"bad --arg (want key=value): {item}", file=sys.stderr)
                return 2
            k, v = item.split("=", 1)
            task_args[k] = v
        token = sys.stdin.read().strip() if args.token == "-" else args.token
        result = PeerClient(ident, encrypted=not args.insecure_local, expected_peer_id=args.expected_peer_id).ask(
            token,
            task=args.task,
            args=task_args or None,
        )
        print(json.dumps(result, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
