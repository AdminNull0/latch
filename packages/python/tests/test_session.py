from __future__ import annotations

from latch.identity import Identity, InviteError
from latch.peer import PeerClient, PeerServer


def test_peer_session_multiple_asks():
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(
            advertise_host="127.0.0.1",
            scopes=["tool.echo", "session.read"],
            ttl_seconds=60,
        )
        client = PeerClient(agent, encrypted=True)
        with client.session(token) as sess:
            echo = sess.ask("tool.echo", args={"x": True})
            summary = sess.ask("get_session_summary")
        assert echo["type"] == "task.result"
        assert echo["payload"]["echo"]["x"] is True
        assert summary["type"] == "task.result"
        assert summary["payload"]["client_peer_id"] == agent.peer_id
    finally:
        server.stop()


def test_peer_session_denies_missing_scope():
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"])
        client = PeerClient(agent)
        with client.session(token) as sess:
            try:
                sess.ask("get_session_summary")
                raised = False
            except InviteError as exc:
                raised = str(exc).startswith("scope_not_granted:")
            assert raised
    finally:
        server.stop()
