import base64
import socket
import struct
import time

import pytest

from latch.framing import read_frame, write_frame
from latch.identity import Identity, InviteError, verify_invite
from latch.peer import PeerClient, PeerServer
from latch.security import handshake_message
from latch.security import RevocationStore


def test_bound_subject_revocation_and_expiry():
    operator, agent, other = (Identity.generate() for _ in range(3))
    server = PeerServer(operator, host="127.0.0.1", allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", subject_peer_id=agent.peer_id)
        with pytest.raises((InviteError, ConnectionError, OSError)):
            PeerClient(other).ask(token)
        with PeerClient(agent, expected_peer_id=operator.peer_id).session(token) as session:
            assert session.ask()["type"] == "task.result"
            server.revoke(token)
            with pytest.raises((ConnectionError, OSError)):
                session.ask()
        with pytest.raises((InviteError, ConnectionError, OSError)):
            PeerClient(agent).ask(token)
        expiring = server.invite(advertise_host="127.0.0.1", ttl_seconds=2)
        with PeerClient(agent).session(expiring) as session:
            time.sleep(2.1)
            with pytest.raises((ConnectionError, OSError)):
                session.ask()
        with pytest.raises(InviteError, match="peer_mismatch"):
            PeerClient(agent, expected_peer_id=other.peer_id).session(token)
        with pytest.raises(InviteError, match="tls_required"):
            PeerClient(agent, encrypted=False).session(token)
    finally:
        server.stop()


def test_unknown_task_spoof_and_invalid_proof():
    operator, agent, attacker = (Identity.generate() for _ in range(3))
    calls = []
    server = PeerServer(operator, host="127.0.0.1", encrypted=False, on_task=lambda msg: calls.append(msg) or {}, allow_bearer_invites=True)
    _, port = server.start()
    token = server.invite(advertise_host="127.0.0.1")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            write_frame(sock, {"type": "hello", "version": 2, "peer_id": agent.peer_id,
                                "public_key": agent.public_key_b64(), "invite": token})
            challenge = read_frame(sock)
            message = handshake_message(token, challenge["nonce"], agent.peer_id, operator.peer_id)
            write_frame(sock, {"type": "hello.proof", "signature": base64.b64encode(attacker.sign(message)).decode()})
            with pytest.raises((ConnectionError, OSError)):
                read_frame(sock)
        with PeerClient(agent, encrypted=False).session(token) as session:
            write_frame(session._sock, {"type": "task.request", "from": agent.peer_id, "to": operator.peer_id,
                                        "payload": {"task": "delete_account"}})
            assert read_frame(session._sock)["payload"]["error"] == "scope_denied"
            write_frame(session._sock, {"type": "task.request", "from": attacker.peer_id, "to": operator.peer_id,
                                        "payload": {"task": "get_session_summary"}})
            with pytest.raises((ConnectionError, OSError)):
                read_frame(session._sock)
        assert not calls
    finally:
        server.stop()


def test_policy_rate_limit_and_handler_failure():
    operator, agent = Identity.generate(), Identity.generate()
    server = PeerServer(operator, host="127.0.0.1", requests_per_minute=2,
                        authorize=lambda *_: False, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        with PeerClient(agent).session(token) as session:
            assert session.ask()["payload"]["error"] == "access_denied"
            assert session.ask()["payload"]["error"] == "access_denied"
            assert session.ask()["payload"]["error"] == "rate_limited"
    finally:
        server.stop()


def test_invalid_frames_and_token_encoding():
    a, b = socket.socketpair()
    try:
        a.sendall(struct.pack(">I", 2**30))
        with pytest.raises(ValueError, match="message_too_large"):
            read_frame(b)
    finally:
        a.close()
        b.close()
    server = PeerServer(Identity.generate(), host="127.0.0.1", allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=[])
        assert verify_invite(token)["scopes"] == []
        with pytest.raises(InviteError):
            verify_invite(token + "=")
    finally:
        server.stop()


def test_subject_required_by_default_and_persistent_revocation(tmp_path):
    server = PeerServer(Identity.generate())
    server.start()
    try:
        with pytest.raises(ValueError, match="subject_required"):
            server.invite(advertise_host="127.0.0.1")
    finally:
        server.stop()
    path = tmp_path / "revocations.db"
    first = RevocationStore(path)
    second = RevocationStore(path)
    first.revoke("a" * 64)
    assert second.contains("a" * 64)
    assert not second.contains("b" * 64)


def test_policy_timeout_denies():
    from latch.security import PolicyRunner
    runner = PolicyRunner(1, 0.02)
    assert not runner.permits(lambda: (time.sleep(0.1), True)[1])
    assert not runner.permits(lambda: True)


def test_production_profile_requires_security_controls(tmp_path):
    operator, agent = Identity.generate(), Identity.generate()
    with pytest.raises(ValueError, match="production_requires"):
        PeerServer(operator, production=True)
    for options in (
        {"encrypted": False}, {"allow_bearer_invites": True}, {"authorize": None},
        {"revocation_db": ":memory:"}, {"revocation_db": ""},
    ):
        config = {"authorize": lambda *_: True, "revocation_db": tmp_path / "revoked.db", **options}
        with pytest.raises(ValueError, match="production_requires"):
            PeerServer(operator, production=True, **config)
    for options in ({}, {"expected_peer_id": "invalid"},
                    {"expected_peer_id": operator.peer_id, "encrypted": False}):
        with pytest.raises(ValueError, match="production_requires"):
            PeerClient(agent, production=True, **options)
    server = PeerServer(operator, production=True, authorize=lambda *_: True,
                        revocation_db=tmp_path / "revoked.db")
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", subject_peer_id=agent.peer_id)
        client = PeerClient(agent, production=True, expected_peer_id=operator.peer_id)
        assert client.ask(token)["type"] == "task.result"
    finally:
        server.stop()


def test_registered_task_object_authorization():
    operator, owner, other = (Identity.generate() for _ in range(3))
    scopes = {"tool.read": "resource.read"}
    owners = {"one": owner.peer_id, "two": other.peer_id}
    server = PeerServer(operator, task_scopes=scopes,
                        authorize=lambda peer, task, args: peer == owners.get(args.get("resource")),
                        on_task=lambda msg: {"payload": {"resource": msg["payload"]["args"]["resource"]}})
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["resource.read"],
                              subject_peer_id=owner.peer_id)
        client = PeerClient(owner, task_scopes=scopes)
        assert client.ask(token, task="tool.read", args={"resource": "one"})["type"] == "task.result"
        denied = client.ask(token, task="tool.read", args={"resource": "two"})
        assert denied["payload"]["error"] == "access_denied"
    finally:
        server.stop()


def test_tls_rotation_preserves_sessions_and_reissues_pins():
    operator, agent = Identity.generate(), Identity.generate()
    server = PeerServer(operator)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", subject_peer_id=agent.peer_id)
        client = PeerClient(agent)
        with client.session(token) as session:
            server.rotate_tls()
            assert session.ask()["type"] == "task.result"
            with pytest.raises((InviteError, OSError)):
                client.ask(token)
            replacement = server.invite(advertise_host="127.0.0.1", subject_peer_id=agent.peer_id)
            assert client.ask(replacement)["type"] == "task.result"
    finally:
        server.stop()
