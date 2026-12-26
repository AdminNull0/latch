"""TCP peer: v1 cleartext (local only) or TLS 1.3 with peer_id binding."""

from __future__ import annotations

import json
import socket
import ssl
import threading
import uuid
from typing import Any, Callable

from .errors import Err
from .framing import read_frame, write_frame
from .identity import Identity, InviteError, create_invite, verify_invite
from .scopes import required_scope_for_task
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
        host: str = "0.0.0.0",
        port: int = 0,
        on_task: TaskHandler | None = None,
        encrypted: bool = False,
    ) -> None:
        self.identity = identity
        self.host = host
        self.port = port
        self.on_task = on_task or default_task_handler
        self.encrypted = encrypted
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.bind_host = host
        self.bind_port = 0
        self._tls: TlsMaterial | None = None
        self._ssl_ctx: ssl.SSLContext | None = None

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

    def invite(self, *, advertise_host: str, scopes: list[str] | None = None, ttl_seconds: int = 3600) -> str:
        if not self.bind_port:
            raise RuntimeError("server not started")
        tls_cert = self._tls.cert_pem_text() if self.encrypted and self._tls else None
        return create_invite(
            self.identity,
            host=advertise_host,
            port=self.bind_port,
            scopes=scopes,
            ttl_seconds=ttl_seconds,
            tls_cert=tls_cert,
        )

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2)
        if self._tls:
            self._tls.close()
            self._tls = None

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _wrap(self, conn: socket.socket) -> socket.socket:
        if not self.encrypted:
            return conn
        assert self._ssl_ctx is not None
        return self._ssl_ctx.wrap_socket(conn, server_side=True)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn = self._wrap(conn)
        except ssl.SSLError:
            conn.close()
            return
        with conn:
            try:
                hello = read_frame(conn)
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
                    mtype = msg.get("type")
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
                        task = (msg.get("payload") or {}).get("task") or "get_session_summary"
                        need = required_scope_for_task(str(task))
                        if need not in granted_scopes:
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
                        write_frame(conn, self.on_task(msg))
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
    """Built-in handlers for demo tasks (session summary + tool.echo)."""
    payload = msg.get("payload") or {}
    task = payload.get("task") or "get_session_summary"
    if task == "tool.echo":
        body = {
            "task": task,
            "echo": payload.get("args", {}),
            "note": "scoped tool right — invite must include tool.echo",
        }
    else:
        body = {
            "task": task,
            "done": 3,
            "pending": 2,
            "files_edited": 2,
            "errors": 1,
            "note": "demo summary — replace with real session reader",
        }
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
        encrypted: bool = False,
        timeout: float = 10.0,
        tls_insecure_lab: bool = False,
    ) -> None:
        self.identity = identity
        self.token = token
        self.encrypted = encrypted
        self.timeout = timeout
        self.tls_insecure_lab = tls_insecure_lab_enabled(tls_insecure_lab)
        self.invite = verify_invite(token)
        self.scopes: list[str] = list(self.invite.get("scopes") or [])
        self.remote_peer_id: str = str(self.invite["peer_id"])
        self._sock: socket.socket | None = None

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
        raw = socket.create_connection((host, port), timeout=self.timeout)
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
                    "peer_id": self.identity.peer_id,
                    "public_key": self.identity.public_key_b64(),
                    "invite": self.token,
                },
            )
            hello_ok = read_frame(sock)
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
        need = required_scope_for_task(task)
        if need not in self.scopes:
            raise InviteError(Err.scope_not_granted(need))
        task_payload: dict[str, Any] = {"task": task}
        if args is not None:
            task_payload["args"] = args
        write_frame(
            self._sock,
            {
                "id": str(uuid.uuid4()),
                "type": "task.request",
                "payload": task_payload,
                "from": self.identity.peer_id,
                "to": self.remote_peer_id,
            },
        )
        return read_frame(self._sock)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            write_frame(sock, {"type": "close"})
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
        encrypted: bool = False,
        tls_insecure_lab: bool = False,
    ) -> None:
        self.identity = identity
        self.encrypted = encrypted
        self.tls_insecure_lab = tls_insecure_lab

    def session(self, token: str, *, timeout: float = 10.0) -> PeerSession:
        return PeerSession(
            self.identity,
            token,
            encrypted=self.encrypted,
            timeout=timeout,
            tls_insecure_lab=self.tls_insecure_lab,
        )

    def ask(
        self,
        token: str,
        *,
        task: str = "get_session_summary",
        args: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        need = required_scope_for_task(task)
        verify_invite(token, required_scope=need)
        with self.session(token, timeout=timeout) as sess:
            return sess.ask(task, args=args)
