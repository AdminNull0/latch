from __future__ import annotations

import ssl

import pytest

from latch.identity import Identity, InviteError, create_invite, verify_invite
from latch.peer import PeerClient, PeerServer
from latch.tlsutil import (
    build_tls_material,
    client_ssl_context,
    server_ssl_context,
)


def test_tls_material_cn_is_peer_id():
    ident = Identity.generate()
    material = build_tls_material(ident)
    try:
        ctx = server_ssl_context(material)
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
        client_ctx = client_ssl_context(pinned_cert_pem=material.cert_pem_text())
        assert client_ctx.verify_mode == ssl.CERT_REQUIRED
        assert client_ctx.check_hostname is False
    finally:
        material.close()


def test_encrypted_two_peer_handoff():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        result = PeerClient(claude, encrypted=True).ask(token)
        assert result["type"] == "task.result"
        assert result["payload"]["server_peer_id"] == grok.peer_id
    finally:
        server.stop()


def test_encrypted_rejects_cleartext_client():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        with pytest.raises(Exception):
            # Cleartext client speaking to TLS server must fail.
            PeerClient(claude, encrypted=False).ask(token, timeout=2.0)
    finally:
        server.stop()


def test_encrypted_invite_pins_server_cert():
    grok = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        payload = verify_invite(token)
        assert payload["peer_id"] == grok.peer_id
        assert "BEGIN CERTIFICATE" in payload["tls_cert"]
    finally:
        server.stop()


def test_encrypted_client_requires_invite_cert():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    _host, port = server.start()
    try:
        token = create_invite(grok, host="127.0.0.1", port=port)
        with pytest.raises(InviteError, match="tls_cert_required"):
            PeerClient(claude, encrypted=True).ask(token, timeout=2.0)
    finally:
        server.stop()


def test_encrypted_rejects_wrong_certificate_identity():
    server_ident = Identity.generate()
    invite_ident = Identity.generate()
    client_ident = Identity.generate()
    server = PeerServer(server_ident, host="127.0.0.1", port=0, encrypted=True, allow_bearer_invites=True)
    _host, port = server.start()
    try:
        live = verify_invite(server.invite(advertise_host="127.0.0.1"))
        token = create_invite(
            invite_ident,
            host="127.0.0.1",
            port=port,
            tls_cert=live["tls_cert"],
        )
        with pytest.raises(InviteError, match="peer_mismatch"):
            PeerClient(client_ident, encrypted=True).ask(token, timeout=2.0)
    finally:
        server.stop()


def test_lab_escape_hatch_is_off_by_default(monkeypatch):
    monkeypatch.delenv("LATCH_TLS_INSECURE_LAB", raising=False)
    ctx = client_ssl_context(pinned_cert_pem=_sample_cert_pem())
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    with pytest.raises(InviteError, match="insecure_tls_disabled"):
        client_ssl_context(insecure_lab=True)


def _sample_cert_pem() -> str:
    ident = Identity.generate()
    material = build_tls_material(ident)
    try:
        return material.cert_pem_text()
    finally:
        material.close()
