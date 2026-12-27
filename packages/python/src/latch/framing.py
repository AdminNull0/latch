"""Length-prefixed JSON framing (protocol v1 frozen)."""

from __future__ import annotations

import json
import socket
import struct
import time
import math
from typing import Any

MAX_FRAME = 1024 * 1024


def encode_frame(obj: Any) -> bytes:
    body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ValueError("message_too_large")
    return struct.pack(">I", len(body)) + body


def write_frame(sock: socket.socket, obj: Any) -> None:
    sock.sendall(encode_frame(obj))


def _recv_exact(sock: socket.socket, n: int, deadline: float | None = None) -> bytes:
    chunks: list[bytes] = []
    got = 0
    while got < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("frame_timeout")
            current = sock.gettimeout()
            sock.settimeout(min(current, remaining) if current is not None else remaining)
        chunk = sock.recv(n - got)
        if not chunk:
            raise ConnectionError("connection closed while reading frame")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def read_frame(sock: socket.socket, *, max_size: int = MAX_FRAME) -> dict[str, Any]:
    timeout = sock.gettimeout()
    deadline = time.monotonic() + (timeout if timeout is not None else 30)
    try:
        header = _recv_exact(sock, 4, deadline)
        (n,) = struct.unpack(">I", header)
        if n > max_size:
            raise ValueError("message_too_large")
        body = _recv_exact(sock, n, deadline)
    finally:
        sock.settimeout(timeout)
    try:
        obj = json.loads(body.decode("utf-8"), parse_constant=lambda _: _invalid_number())
    except RecursionError as exc:
        raise ValueError("malformed_frame") from exc
    if not isinstance(obj, dict):
        raise ValueError("malformed_frame")
    pending = [(obj, 0)]
    count = 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > 32 or count > 10000:
            raise ValueError("frame_complexity")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("malformed_frame")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
    return obj


def _invalid_number() -> None:
    raise ValueError("malformed_frame")
