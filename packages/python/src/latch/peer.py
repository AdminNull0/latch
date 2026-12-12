"""Minimal TCP peer (protocol v1 cleartext — local / lab only)."""

from __future__ import annotations

import json
import socket
import threading
import uuid
from typing import Any, Callable

from .framing import read_frame, write_frame
from .identity import Identity, InviteError, create_invite, verify_invite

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
    ) -> None:
        self.identity = identity
        self.host = host
        self.port = port
        self.on_task = on_task or default_session_summary
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.bind_host = host
        self.bind_port = 0

    def start(self) -> tuple[str, int]:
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
        return create_invite(
            self.identity,
            host=advertise_host,
            port=self.bind_port,
            scopes=scopes,
            ttl_seconds=ttl_seconds,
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

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                hello = read_frame(conn)
                token = hello.get("invite")
                if not isinstance(token, str):
                    write_frame(conn, {"type": "error", "error": "token mal formado"})
                    return
                try:
                    payload = verify_invite(token)
                except InviteError as exc:
                    write_frame(conn, {"type": "error", "error": str(exc)})
                    return
                # Invite must be ours.
                if payload["peer_id"] != self.identity.peer_id:
                    write_frame(conn, {"type": "error", "error": "firma inválida"})
                    return
                write_frame(
                    conn,
                    {
                        "type": "hello.ok",
                        "peer_id": self.identity.peer_id,
                        "public_key": self.identity.public_key_b64(),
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
                        result = self.on_task(msg)
                        write_frame(conn, result)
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
            except (ConnectionError, OSError, ValueError, json.JSONDecodeError):
                return


def default_session_summary(msg: dict[str, Any]) -> dict[str, Any]:
    task = (msg.get("payload") or {}).get("task") or "get_session_summary"
    summary = {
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
        "payload": summary,
        "from": msg.get("to"),
        "to": msg.get("from"),
    }


class PeerClient:
    """Connect with an invite and run a task (v1 cleartext)."""

    def __init__(self, identity: Identity) -> None:
        self.identity = identity

    def ask(self, token: str, *, task: str = "get_session_summary", timeout: float = 10.0) -> dict[str, Any]:
        payload = verify_invite(token, required_scope="session.read")
        host = payload["address"]["host"]
        port = int(payload["address"]["port"])
        with socket.create_connection((host, port), timeout=timeout) as sock:
            write_frame(
                sock,
                {
                    "type": "hello",
                    "peer_id": self.identity.peer_id,
                    "public_key": self.identity.public_key_b64(),
                    "invite": token,
                },
            )
            hello_ok = read_frame(sock)
            if hello_ok.get("type") == "error":
                raise InviteError(str(hello_ok.get("error")))
            if hello_ok.get("peer_id") != payload["peer_id"]:
                raise InviteError("peer_mismatch")
            req_id = str(uuid.uuid4())
            write_frame(
                sock,
                {
                    "id": req_id,
                    "type": "task.request",
                    "payload": {"task": task},
                    "from": self.identity.peer_id,
                    "to": payload["peer_id"],
                },
            )
            result = read_frame(sock)
            write_frame(sock, {"type": "close"})
            return result
