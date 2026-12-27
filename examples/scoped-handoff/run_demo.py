#!/usr/bin/env python3
"""Scoped capability handoff demo (~30s).

Shows: Operator issues a short-lived invite with tool.echo only.
Agent A can run tool.echo; Agent B is denied session.read and tool.write.
Exit 0 only if allow + both denies behave as expected.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python" / "src"))

from latch.identity import Identity, InviteError  # noqa: E402
from latch.peer import PeerClient, PeerServer  # noqa: E402


def main() -> int:
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, encrypted=True)
    host, port = server.start()
    try:
        # Narrow right: only tool.echo, expires in 2 minutes
        token = server.invite(
            advertise_host="127.0.0.1",
            scopes=["tool.echo"],
            ttl_seconds=120,
            subject_peer_id=agent.peer_id,
        )
        print(
            json.dumps(
                {
                    "operator_peer_id": operator.peer_id[:16] + "…",
                    "agent_peer_id": agent.peer_id[:16] + "…",
                    "listen": f"{host}:{port}",
                    "scopes": ["tool.echo"],
                    "ttl_seconds": 120,
                    "transport": "tls1.3",
                },
                indent=2,
            )
        )

        client = PeerClient(agent, encrypted=True)

        # 1) Allowed: scoped tool right
        allowed = client.ask(token, task="tool.echo", args={"msg": "handoff-ok"})
        print("ALLOW tool.echo →", json.dumps(allowed.get("payload"), indent=2))
        ok_allow = (
            allowed.get("type") == "task.result"
            and allowed.get("payload", {}).get("echo", {}).get("msg") == "handoff-ok"
        )

        # 2) Denied client-side: invite lacks session.read
        denied_session = False
        try:
            client.ask(token, task="get_session_summary")
        except InviteError as exc:
            denied_session = str(exc).startswith("scope_not_granted:")
            print("DENY get_session_summary →", str(exc))

        # 3) Denied client-side: invite lacks tool.write
        denied_write = False
        try:
            client.ask(token, task="tool.write")
        except InviteError as exc:
            denied_write = str(exc) == "unknown_task"
            print("DENY tool.write →", str(exc))

        # 4) Multi-task session: hello once, two echo calls
        with client.session(token) as sess:
            a = sess.ask("tool.echo", args={"n": 1})
            b = sess.ask("tool.echo", args={"n": 2})
        ok_session = (
            a.get("type") == "task.result"
            and b.get("type") == "task.result"
            and a.get("payload", {}).get("echo", {}).get("n") == 1
            and b.get("payload", {}).get("echo", {}).get("n") == 2
        )
        print("SESSION multi-task →", "ok" if ok_session else "fail")

        ok = ok_allow and denied_session and denied_write and ok_session
        print("SCOPED_HANDOFF_OK" if ok else "SCOPED_HANDOFF_FAIL")
        return 0 if ok else 1
    finally:
        server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
