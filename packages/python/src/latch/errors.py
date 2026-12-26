"""Stable English error codes for invite / peer failures."""

from __future__ import annotations


class Err:
    MALFORMED_TOKEN = "malformed_token"
    INVALID_SIGNATURE = "invalid_signature"
    TOKEN_EXPIRED = "token_expired"
    PEER_MISMATCH = "peer_mismatch"
    TLS_CERT_REQUIRED = "tls_cert_required"
    SCOPE_DENIED = "scope_denied"
    MESSAGE_TOO_LARGE = "message_too_large"

    @staticmethod
    def scope_not_granted(scope: str) -> str:
        return f"scope_not_granted:{scope}"
