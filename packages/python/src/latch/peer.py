"""TCP peer: v1 cleartext (local only) or TLS 1.3 with peer_id binding."""

from __future__ import annotations

import json
import base64
import re
import secrets
import socket
import ssl
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from .errors import Err
from .framing import read_frame, write_frame
from .identity import Identity, InviteError, create_invite, verify_invite
from .scopes import required_scope_for_task, task_registry
from .security import IdentityRateLimiter, PolicyRunner, RevocationStore, handshake_message, invite_fingerprint, verify_client_proof
from .tlsutil import (
    TlsMaterial,
    assert_peer_certificate,
    build_tls_material,
    client_ssl_context,
    peer_id_from_cert_pem,
    server_ssl_context,
    tls_insecure_lab_enabled,
)

TaskHandler = Callable[[dict[str, Any]], dict[str, Any]]


class PeerServer:
    """Listen for invite-authenticated clients and answer tasks."""

    def __init__(
        self,
        identity: Identity,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        on_task: TaskHandler | None = None,
        encrypted: bool = True,
        task_scopes: dict[str, str] | None = None,
        max_connections: int = 64,
        handshake_timeout: float = 10,
        idle_timeout: float = 60,
        requests_per_minute: int = 120,
        authorize: Callable[[str, str, dict[str, Any]], bool] | None = None,
        revocation_db: str | None = None,
        allow_bearer_invites: bool = False,
        on_security_event: Callable[[dict[str, Any]], None] | None = None,
        policy_timeout: float = 3,
        distributed_policy: Callable[[dict[str, str]], bool] | None = None,
        production: bool = False,
    ) -> None:
        if production and (not encrypted or allow_bearer_invites or not callable(authorize) or
                           not isinstance(revocation_db, (str, Path)) or
                           not str(revocation_db).strip() or str(revocation_db) == ":memory:" or
                           str(revocation_db).startswith("file:")):
            raise ValueError("production_requires_tls_authorization_and_persistent_revocation")
        self.identity = identity
        self.host = host
        self.port = port
        self.on_task = on_task or default_task_handler
        self.encrypted = encrypted
        if not encrypted and host not in ("127.0.0.1", "localhost"):
            raise ValueError("cleartext_requires_loopback")
        if max_connections < 1 or handshake_timeout <= 0 or idle_timeout <= 0:
            raise ValueError("invalid_server_limits")
        self.task_scopes = task_registry(task_scopes)
        self._slots = threading.BoundedSemaphore(max_connections)
        self.handshake_timeout = handshake_timeout
        self.idle_timeout = idle_timeout
        self._limiter = IdentityRateLimiter(requests_per_minute)
        self._policy_runner = PolicyRunner(max_connections, policy_timeout)
        self.authorize = authorize
        self.distributed_policy = distributed_policy
        self.allow_bearer_invites = allow_bearer_invites
        self.on_security_event = on_security_event
        self._revocation_store = RevocationStore(revocation_db) if revocation_db else None
        self._revoked: set[str] = set()
        self._policy_lock = threading.Lock()
        self._connections: set[socket.socket] = set()
        self._connections_lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.bind_host = host
        self.bind_port = 0
        self._tls: TlsMaterial | None = None
        self._ssl_ctx: ssl.SSLContext | None = None
        self._tls_lock = threading.Lock()

    def start(self) -> tuple[str, int]:
        if self.encrypted:
            self._tls = build_tls_material(self.identity)
            self._ssl_ctx = server_ssl_context(self._tls)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(8)
        sock.settimeout(0.5)
        self._sock = sock
        self.bind_host, self.bind_port = sock.getsockname()[:2]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="latch-peer-server", daemon=True)
        self._thread.start()
        return self.bind_host, self.bind_port

    def invite(self, *, advertise_host: str, scopes: list[str] | None = None, ttl_seconds: int = 3600,
               subject_peer_id: str | None = None) -> str:
        if subject_peer_id is None and not self.allow_bearer_invites:
            raise ValueError("subject_required")
        if not self.bind_port:
            raise RuntimeError("server not started")
        with self._tls_lock:
            tls_cert = self._tls.cert_pem_text() if self.encrypted and self._tls else None
        return create_invite(
            self.identity,
            host=advertise_host,
            port=self.bind_port,
            scopes=scopes,
            ttl_seconds=ttl_seconds,
            tls_cert=tls_cert,
            subject_peer_id=subject_peer_id,
        )

    def rotate_tls(self) -> None:
        """Replace the certificate for new connections. Existing sessions remain open."""
        if not self.encrypted or not self._sock or self._stop.is_set():
            raise RuntimeError("tls_server_not_running")
        material = build_tls_material(self.identity)
        try:
            context = server_ssl_context(material)
        except Exception:
            material.close()
            raise
        with self._tls_lock:
            old = self._tls
            self._tls, self._ssl_ctx = material, context
        if old:
            old.close()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2)
        with self._connections_lock:
            for conn in self._connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                conn.close()
        with self._tls_lock:
            if self._tls:
                self._tls.close()
                self._tls = None

    def revoke(self, token: str) -> None:
        """Revoke an exact invite for this server process, including open sessions."""
        with self._policy_lock:
            self._revoked.add(invite_fingerprint(token))
        if self._revocation_store:
            self._revocation_store.revoke(invite_fingerprint(token))

    def _check_active(self, payload: dict[str, Any], fingerprint: str) -> None:
        with self._policy_lock:
            revoked = fingerprint in self._revoked
        if self._revocation_store:
            revoked = revoked or self._revocation_store.contains(fingerprint)
        if revoked or payload["expires"] <= time.time():
            raise InviteError("invite_inactive")

    def _event(self, decision: str, peer_id: str | None = None, task: str | None = None) -> None:
        if self.on_security_event is not None:
            event = {"timestamp": int(time.time()), "decision": decision, "peer_id": peer_id, "task": task}
            try:
                self.on_security_event(event)
            except Exception:
                pass

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._run_connection, args=(conn,), daemon=True).start()

    def _run_connection(self, conn: socket.socket) -> None:
        raw = conn
        try:
            conn.settimeout(self.handshake_timeout)
            with self._connections_lock:
                self._connections.add(conn)
            conn = self._wrap(conn)
            with self._connections_lock:
                self._connections.discard(raw)
                self._connections.add(conn)
            if self._stop.is_set():
                return
            self._handle(conn)
        except (OSError, ValueError, TypeError):
            conn.close()
        finally:
            conn.close()
            with self._connections_lock:
                self._connections.discard(raw)
                self._connections.discard(conn)
            self._slots.release()

    def _wrap(self, conn: socket.socket) -> socket.socket:
        if not self.encrypted:
            return conn
        with self._tls_lock:
            context = self._ssl_ctx
        if context is None:
            raise OSError("tls_server_not_running")
        return context.wrap_socket(conn, server_side=True)

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                hello = read_frame(conn, max_size=64 * 1024)
                if hello.get("type") != "hello" or hello.get("version") != 2:
                    raise InviteError("malformed_handshake")
                token = hello.get("invite")
                if not isinstance(token, str):
                    write_frame(conn, {"type": "error", "error": Err.MALFORMED_TOKEN})
                    return
                try:
                    payload = verify_invite(token)
                except InviteError as exc:
                    write_frame(conn, {"type": "error", "error": str(exc)})
                    return
                if payload["peer_id"] != self.identity.peer_id:
                    write_frame(conn, {"type": "error", "error": Err.INVALID_SIGNATURE})
                    return
                fingerprint = invite_fingerprint(token)
                self._check_active(payload, fingerprint)
                client_id = hello.get("peer_id")
                if payload.get("subject_peer_id") is None and not self.allow_bearer_invites:
                    raise InviteError("subject_required")
                if payload.get("subject_peer_id") not in (None, client_id):
                    raise InviteError("client_auth_failed")
                public_key = hello.get("public_key")
                if not isinstance(public_key, str):
                    raise InviteError("client_auth_failed")
                nonce = secrets.token_hex(32)
                message = handshake_message(token, nonce, client_id, self.identity.peer_id)
                write_frame(conn, {"type": "hello.challenge", "nonce": nonce, "peer_id": self.identity.peer_id})
                proof = read_frame(conn, max_size=4096)
                if proof.get("type") != "hello.proof" or not isinstance(proof.get("signature"), str):
                    raise InviteError("client_auth_failed")
                verify_client_proof(public_key, client_id, proof["signature"], message)
                self._check_active(payload, fingerprint)
                conn.settimeout(self.idle_timeout)
                granted_scopes = payload.get("scopes") or []
                if not isinstance(granted_scopes, list):
                    granted_scopes = []
                granted_scopes = [s for s in granted_scopes if isinstance(s, str)]
                write_frame(
                    conn,
                    {
                        "type": "hello.ok",
                        "peer_id": self.identity.peer_id,
                        "public_key": self.identity.public_key_b64(),
                        "transport": "tls1.3" if self.encrypted else "tcp-clear",
                        "scopes": granted_scopes,
                    },
                )
                while True:
                    msg = read_frame(conn)
                    self._check_active(payload, fingerprint)
                    if msg.get("from") != client_id or msg.get("to") != self.identity.peer_id:
                        raise InviteError("peer_mismatch")
                    mtype = msg.get("type")
                    if mtype != "close" and not self._limiter.allow(client_id):
                        self._event("rate_limited", client_id)
                        write_frame(conn, {"type": "error", "payload": {"error": "rate_limited"},
                                           "id": msg.get("id"),
                                           "from": self.identity.peer_id, "to": client_id})
                        continue
                    if mtype == "ping":
                        write_frame(
                            conn,
                            {
                                "id": msg.get("id") or str(uuid.uuid4()),
                                "type": "pong",
                                "payload": msg.get("payload") or {},
                                "from": self.identity.peer_id,
                                "to": msg.get("from"),
                            },
                        )
                        continue
                    if mtype == "task.request":
                        body = msg.get("payload")
                        task = body.get("task") if isinstance(body, dict) else None
                        need = required_scope_for_task(task, self.task_scopes)
                        if need is None or need not in granted_scopes:
                            self._event("scope_denied", client_id, task if need is not None else None)
                            write_frame(
                                conn,
                                {
                                    "id": msg.get("id") or str(uuid.uuid4()),
                                    "type": "error",
                                    "payload": {
                                        "error": Err.SCOPE_DENIED,
                                        "task": task,
                                        "required_scope": need,
                                        "granted_scopes": granted_scopes,
                                    },
                                    "from": self.identity.peer_id,
                                    "to": msg.get("from"),
                                },
                            )
                            continue
                        if (set(body) - {"task", "args"} or
                                ("args" in body and not isinstance(body["args"], dict))):
                            write_frame(conn, {"type": "error", "payload": {"error": "invalid_request"},
                                               "id": msg.get("id"),
                                               "from": self.identity.peer_id, "to": client_id})
                            continue
                        if self.authorize is not None:
                            permitted = self._policy_runner.permits(self.authorize, client_id, task, body.get("args", {}))
                            if not permitted:
                                self._event("access_denied", client_id, task)
                                write_frame(conn, {"type": "error", "payload": {"error": "access_denied"},
                                                   "id": msg.get("id"),
                                                   "from": self.identity.peer_id, "to": client_id})
                                continue
                        if self.distributed_policy is not None and not self._policy_runner.permits(
                            self.distributed_policy, {"issuer": self.identity.peer_id, "fingerprint": fingerprint,
                                                      "subject": client_id, "task": task}
                        ):
                            self._event("access_denied", client_id, task)
                            write_frame(conn, {"type": "error", "payload": {"error": "access_denied"},
                                               "id": msg.get("id"), "from": self.identity.peer_id, "to": client_id})
                            continue
                        self._check_active(payload, fingerprint)
                        self._event("allowed", client_id, task)
                        try:
                            result = self.on_task(msg)
                            if not isinstance(result, dict) or not isinstance(result.get("payload"), dict):
                                raise ValueError("invalid_result")
                            result = {"type": "task.result", "id": msg.get("id"), "payload": result["payload"],
                                      "from": self.identity.peer_id, "to": client_id}
                            write_frame(conn, result)
                        except Exception:
                            write_frame(conn, {"type": "error", "payload": {"error": "task_failed"},
                                               "id": msg.get("id"),
                                               "from": self.identity.peer_id, "to": client_id})
                        continue
                    if mtype == "close":
                        return
                    write_frame(
                        conn,
                        {
                            "id": msg.get("id") or str(uuid.uuid4()),
                            "type": "error",
                            "payload": {"error": f"unknown_type:{mtype}"},
                            "from": self.identity.peer_id,
                            "to": msg.get("from"),
                        },
                    )
            except (ConnectionError, OSError, ValueError, json.JSONDecodeError, ssl.SSLError):
                return


def default_task_handler(msg: dict[str, Any]) -> dict[str, Any]:
    """Built-in handlers using the verified session envelope."""
    payload = msg.get("payload") or {}
    task = payload.get("task") or "get_session_summary"
    if task == "tool.echo":
        body = {
            "task": task,
            "echo": payload.get("args", {}),
            "note": "scoped tool right — invite must include tool.echo",
        }
    elif task == "get_session_summary":
        body = {
            "task": task,
            "client_peer_id": msg.get("from"),
            "server_peer_id": msg.get("to"),
            "request_id": msg.get("id"),
        }
    else:
        raise ValueError("handler_not_registered")
    return {
        "id": msg.get("id") or str(uuid.uuid4()),
        "type": "task.result",
        "payload": body,
        "from": msg.get("to"),
        "to": msg.get("from"),
    }


default_session_summary = default_task_handler


class PeerSession:
    """Open invite-authenticated connection; run multiple scoped tasks."""

    def __init__(
        self,
        identity: Identity,
        token: str,
        *,
        encrypted: bool = True,
        timeout: float = 10.0,
        tls_insecure_lab: bool = False,
        task_scopes: dict[str, str] | None = None,
        expected_peer_id: str | None = None,
        dialer: Callable[[str, int, str], socket.socket] | None = None,
    ) -> None:
        self.identity = identity
        self.token = token
        self.encrypted = encrypted
        self.timeout = timeout
        self.dialer = dialer
        if dialer and not encrypted:
            raise InviteError("tls_required")
        self.tls_insecure_lab = tls_insecure_lab_enabled(tls_insecure_lab)
        self.invite = verify_invite(token)
        self.task_scopes = task_registry(task_scopes)
        if expected_peer_id is not None and self.invite["peer_id"] != expected_peer_id:
            raise InviteError(Err.PEER_MISMATCH)
        if not encrypted and self.invite.get("tls_cert"):
            raise InviteError("tls_required")
        if not encrypted and self.invite["address"]["host"] not in ("127.0.0.1", "localhost"):
            raise InviteError("cleartext_requires_loopback")
        self.scopes: list[str] = list(self.invite.get("scopes") or [])
        self.remote_peer_id: str = str(self.invite["peer_id"])
        self._sock: socket.socket | None = None
        self._request_lock = threading.Lock()

    def __enter__(self) -> PeerSession:
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def open(self) -> None:
        if self._sock is not None:
            return
        host = self.invite["address"]["host"]
        port = int(self.invite["address"]["port"])
        raw = (self.dialer(host, port, self.remote_peer_id) if self.dialer
               else socket.create_connection((host, port), timeout=self.timeout))
        raw.settimeout(self.timeout)
        sock: socket.socket = raw
        try:
            if self.encrypted:
                pinned = self.invite.get("tls_cert")
                if not self.tls_insecure_lab:
                    if not isinstance(pinned, str):
                        raise InviteError(Err.TLS_CERT_REQUIRED)
                    if peer_id_from_cert_pem(pinned) != self.remote_peer_id:
                        raise InviteError(Err.PEER_MISMATCH)
                ctx = client_ssl_context(
                    pinned_cert_pem=pinned if isinstance(pinned, str) else None,
                    insecure_lab=self.tls_insecure_lab,
                )
                ssock = ctx.wrap_socket(raw, server_hostname=host)
                try:
                    assert_peer_certificate(
                        ssock,
                        expected_peer_id=self.remote_peer_id,
                        pinned_cert_pem=None if self.tls_insecure_lab else pinned,
                    )
                except InviteError:
                    ssock.close()
                    raise
                sock = ssock
            write_frame(
                sock,
                {
                    "type": "hello",
                    "version": 2,
                    "peer_id": self.identity.peer_id,
                    "public_key": self.identity.public_key_b64(),
                    "invite": self.token,
                },
            )
            challenge = read_frame(sock, max_size=4096)
            if challenge.get("type") != "hello.challenge" or challenge.get("peer_id") != self.remote_peer_id:
                raise InviteError(Err.PEER_MISMATCH)
            message = handshake_message(self.token, challenge.get("nonce"), self.identity.peer_id, self.remote_peer_id)
            write_frame(sock, {"type": "hello.proof", "signature": base64.b64encode(self.identity.sign(message)).decode("ascii")})
            hello_ok = read_frame(sock, max_size=64 * 1024)
            if hello_ok.get("type") == "error":
                raise InviteError(str(hello_ok.get("error")))
            if hello_ok.get("peer_id") != self.remote_peer_id:
                raise InviteError(Err.PEER_MISMATCH)
            self._sock = sock
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def ask(self, task: str = "get_session_summary", *, args: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._sock is None:
            raise RuntimeError("session not open")
        need = required_scope_for_task(task, self.task_scopes)
        if need is None:
            raise InviteError("unknown_task")
        if need not in self.scopes:
            raise InviteError(Err.scope_not_granted(need))
        task_payload: dict[str, Any] = {"task": task}
        if args is not None:
            task_payload["args"] = args
        request_id = str(uuid.uuid4())
        if not self._request_lock.acquire(blocking=False):
            raise RuntimeError("session_busy")
        try:
            write_frame(self._sock, {
                "id": request_id,
                "type": "task.request",
                "payload": task_payload,
                "from": self.identity.peer_id,
                "to": self.remote_peer_id,
            })
            result = read_frame(self._sock)
            if (result.get("id") != request_id or result.get("from") != self.remote_peer_id
                    or result.get("to") != self.identity.peer_id or result.get("type") not in ("task.result", "error")):
                self.close()
                raise InviteError("invalid_response")
            return result
        except (OSError, ValueError, ConnectionError):
            self.close()
            raise
        finally:
            self._request_lock.release()

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            write_frame(sock, {"type": "close", "from": self.identity.peer_id, "to": self.remote_peer_id})
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


class PeerClient:
    """Connect with an invite and run a task (or open a multi-task session)."""

    def __init__(
        self,
        identity: Identity,
        *,
        encrypted: bool = True,
        tls_insecure_lab: bool = False,
        task_scopes: dict[str, str] | None = None,
        expected_peer_id: str | None = None,
        dialer: Callable[[str, int, str], socket.socket] | None = None,
        production: bool = False,
    ) -> None:
        if production and (not encrypted or tls_insecure_lab or
                           not isinstance(expected_peer_id, str) or
                           not re.fullmatch(r"[0-9a-f]{64}", expected_peer_id)):
            raise ValueError("production_requires_tls_and_expected_peer_id")
        self.identity = identity
        self.encrypted = encrypted
        self.tls_insecure_lab = tls_insecure_lab
        self.task_scopes = task_scopes
        self.expected_peer_id = expected_peer_id
        self.dialer = dialer

    def session(self, token: str, *, timeout: float = 10.0) -> PeerSession:
        return PeerSession(
            self.identity,
            token,
            encrypted=self.encrypted,
            timeout=timeout,
            tls_insecure_lab=self.tls_insecure_lab,
            task_scopes=self.task_scopes,
            expected_peer_id=self.expected_peer_id,
            dialer=self.dialer,
        )

    def ask(
        self,
        token: str,
        *,
        task: str = "get_session_summary",
        args: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        need = required_scope_for_task(task, task_registry(self.task_scopes))
        if need is None:
            raise InviteError("unknown_task")
        verify_invite(token, required_scope=need)
        with self.session(token, timeout=timeout) as sess:
            return sess.ask(task, args=args)
