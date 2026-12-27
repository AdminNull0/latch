from __future__ import annotations

import socket

import pytest

from latch.framing import read_frame, write_frame
from latch.identity import Identity, InviteError
from latch.peer import PeerClient, PeerServer
from latch.scopes import required_scope_for_task


def test_required_scope_mapping():
    assert required_scope_for_task("get_session_summary") == "session.read"
    assert required_scope_for_task("tool.echo") == "tool.echo"
    assert required_scope_for_task("tool.write") is None


def test_scoped_invite_allows_echo_denies_session():
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"], ttl_seconds=60)
        client = PeerClient(agent, encrypted=True)
        ok = client.ask(token, task="tool.echo", args={"n": 1})
        assert ok["type"] == "task.result"
        assert ok["payload"]["echo"]["n"] == 1
        with pytest.raises(InviteError):
            client.ask(token, task="get_session_summary")
    finally:
        server.stop()


def test_server_enforces_scope_on_task_request():
    """Server returns scope_denied if client presents invite then asks out-of-scope."""
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, encrypted=False, allow_bearer_invites=True)
    _host, port = server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"])
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            write_frame(
                sock,
                {
                    "type": "hello",
                    "version": 2,
                    "peer_id": agent.peer_id,
                    "public_key": agent.public_key_b64(),
                    "invite": token,
                },
            )
            import base64
            from latch.security import handshake_message
            challenge = read_frame(sock)
            message = handshake_message(token, challenge["nonce"], agent.peer_id, operator.peer_id)
            write_frame(sock, {"type": "hello.proof", "signature": base64.b64encode(agent.sign(message)).decode()})
            hello = read_frame(sock)
            assert hello["type"] == "hello.ok"
            write_frame(
                sock,
                {
                    "id": "1",
                    "type": "task.request",
                    "payload": {"task": "get_session_summary"},
                    "from": agent.peer_id,
                    "to": operator.peer_id,
                },
            )
            err = read_frame(sock)
            assert err["type"] == "error"
            assert err["payload"]["error"] == "scope_denied"
            assert err["payload"]["required_scope"] == "session.read"
        finally:
            sock.close()
    finally:
        server.stop()


def test_tls_server_enforces_scope_when_client_skips_check():
    """TLS session: client can observe stable scope_denied if it skips its own check."""
    operator = Identity.generate()
    agent = Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"])
        client = PeerClient(agent, encrypted=True)
        with client.session(token) as sess:
            write_frame(
                sess._sock,
                {
                    "id": "skip-client-scope",
                    "type": "task.request",
                    "payload": {"task": "get_session_summary"},
                    "from": agent.peer_id,
                    "to": operator.peer_id,
                },
            )
            err = read_frame(sess._sock)
            assert err["type"] == "error"
            assert err["payload"]["error"] == "scope_denied"
            assert err["payload"]["task"] == "get_session_summary"
            assert err["payload"]["required_scope"] == "session.read"
            assert err["payload"]["granted_scopes"] == ["tool.echo"]
    finally:
        server.stop()
