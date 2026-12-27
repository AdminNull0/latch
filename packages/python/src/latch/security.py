"""Handshake authentication and bounded protocol helpers."""

import base64
import hashlib
import re
import threading
import time
import os
import sqlite3
from pathlib import Path
from contextlib import closing
from concurrent.futures import Future, TimeoutError as FutureTimeout

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import InviteError, peer_id_from_public_key

_HEX_32 = re.compile(r"^[0-9a-f]{64}$")


def invite_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def handshake_message(token: str, nonce: str, client_id: str, server_id: str) -> bytes:
    if not all(isinstance(v, str) and _HEX_32.fullmatch(v) for v in (nonce, client_id, server_id)):
        raise InviteError("malformed_handshake")
    return "\n".join(("latch-client-auth-v2", invite_fingerprint(token), nonce, client_id, server_id)).encode("ascii")


def verify_client_proof(public_key: str, client_id: str, signature: str, message: bytes) -> None:
    try:
        key = base64.b64decode(public_key, validate=True)
        sig = base64.b64decode(signature, validate=True)
        if len(key) != 32 or len(sig) != 64 or peer_id_from_public_key(key) != client_id:
            raise ValueError()
        Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise InviteError("client_auth_failed") from exc


class IdentityRateLimiter:
    """Bounded process-local token buckets shared by all sessions of an identity."""

    def __init__(self, requests_per_minute: int, max_identities: int = 4096) -> None:
        if requests_per_minute < 1 or max_identities < 1:
            raise ValueError("invalid_rate_limit")
        self.capacity = requests_per_minute
        self.max_identities = max_identities
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, identity: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if identity not in self._buckets and len(self._buckets) >= self.max_identities:
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < 60}
                if len(self._buckets) >= self.max_identities:
                    return False
            tokens, last = self._buckets.get(identity, (float(self.capacity), now))
            tokens = min(self.capacity, tokens + (now - last) * self.capacity / 60)
            allowed = tokens >= 1
            self._buckets[identity] = (tokens - 1 if allowed else tokens, now)
            return allowed


class RevocationStore:
    """Local durable revocations. The database path must be operator-controlled."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(Path(path).resolve())
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS revoked (fingerprint TEXT PRIMARY KEY)")

    def revoke(self, fingerprint: str) -> None:
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("INSERT OR IGNORE INTO revoked VALUES (?)", (fingerprint,))

    def contains(self, fingerprint: str) -> bool:
        try:
            with closing(sqlite3.connect(self.path, timeout=1)) as db:
                return db.execute("SELECT 1 FROM revoked WHERE fingerprint = ?", (fingerprint,)).fetchone() is not None
        except sqlite3.Error as exc:
            raise InviteError("policy_unavailable") from exc


class PolicyRunner:
    """Bound outstanding policy calls even if an integration stops responding."""

    def __init__(self, capacity: int, timeout: float) -> None:
        if capacity < 1 or timeout <= 0:
            raise ValueError("invalid_policy_limits")
        self.slots = threading.BoundedSemaphore(capacity)
        self.timeout = timeout

    def permits(self, callback, *args) -> bool:
        if not self.slots.acquire(blocking=False):
            return False
        future = Future()

        def run() -> None:
            try:
                future.set_result(callback(*args) is True)
            except Exception:
                future.set_result(False)
            finally:
                self.slots.release()

        threading.Thread(target=run, daemon=True).start()
        try:
            return future.result(timeout=self.timeout)
        except FutureTimeout:
            return False
