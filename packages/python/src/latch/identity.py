"""Ed25519 identity + signed invites (protocol v1 frozen)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class InviteError(ValueError):
    """Invite verification failed."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _b64_std_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_std_decode(text: str) -> bytes:
    return base64.b64decode(text)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def peer_id_from_public_key(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()


@dataclass
class Identity:
    seed: bytes
    private_key: Ed25519PrivateKey
    public_key_bytes: bytes
    peer_id: str

    @classmethod
    def generate(cls) -> Identity:
        seed = os.urandom(32)
        return cls.from_seed(seed)

    @classmethod
    def from_seed(cls, seed: bytes) -> Identity:
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public_key_bytes = private_key.public_key().public_bytes_raw()
        return cls(
            seed=seed,
            private_key=private_key,
            public_key_bytes=public_key_bytes,
            peer_id=peer_id_from_public_key(public_key_bytes),
        )

    @classmethod
    def load(cls, path: str | Path) -> Identity:
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        seed = _b64url_decode(data["seed"])
        identity = cls.from_seed(seed)
        if data.get("peer_id") and data["peer_id"] != identity.peer_id:
            raise ValueError("peer_id in file does not match seed")
        return identity

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "seed": _b64url_encode(self.seed),
            "public_key": _b64url_encode(self.public_key_bytes),
            "peer_id": self.peer_id,
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            # Windows may not support POSIX modes; best-effort only.
            pass

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    def public_key_b64(self) -> str:
        """Standard base64 (not urlsafe) — invite v1 wire format."""
        return _b64_std_encode(self.public_key_bytes)


def create_invite(
    identity: Identity,
    *,
    host: str,
    port: int,
    scopes: list[str] | None = None,
    ttl_seconds: int = 3600,
    expires: int | None = None,
) -> str:
    if not (1 <= port <= 65535):
        raise ValueError("port out of range")
    payload = {
        "address": {"host": host, "port": int(port)},
        "expires": int(expires if expires is not None else time.time() + ttl_seconds),
        "peer_id": identity.peer_id,
        "public_key": identity.public_key_b64(),
        "scopes": list(scopes or ["session.read"]),
    }
    payload_bytes = _canonical_json(payload)
    signature = identity.sign(payload_bytes)
    return f"{_b64url_encode(payload_bytes)}.{_b64url_encode(signature)}"


def verify_invite(
    token: str,
    *,
    required_scope: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify invite. Checks run in the order frozen in the protocol spec."""
    now_ts = int(time.time() if now is None else now)
    parts = token.split(".")
    if len(parts) != 2:
        raise InviteError("token mal formado")
    try:
        payload_bytes = _b64url_decode(parts[0])
        signature = _b64url_decode(parts[1])
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 — map all decode/parse failures
        raise InviteError("token mal formado") from exc

    public_key_b64 = payload.get("public_key")
    peer_id = payload.get("peer_id")
    if not isinstance(public_key_b64, str) or not isinstance(peer_id, str):
        raise InviteError("token mal formado")

    try:
        public_key_bytes = _b64_std_decode(public_key_b64)
    except Exception as exc:  # noqa: BLE001
        raise InviteError("token mal formado") from exc

    if peer_id_from_public_key(public_key_bytes) != peer_id:
        raise InviteError("peer_id no corresponde a la clave pública")

    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, payload_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise InviteError("firma inválida") from exc

    expires = payload.get("expires")
    if not isinstance(expires, int) or expires <= now_ts:
        raise InviteError("token expirado")

    scopes = payload.get("scopes")
    if not isinstance(scopes, list):
        raise InviteError("token mal formado")
    if required_scope is not None and required_scope not in scopes:
        raise InviteError(f"alcance '{required_scope}' no concedido")

    address = payload.get("address")
    if not isinstance(address, dict) or "host" not in address or "port" not in address:
        raise InviteError("token mal formado")

    return payload
