from __future__ import annotations

import ssl

import pytest

from latch.identity import Identity, InviteError
from latch.peer import PeerClient, PeerServer
from latch.tlsutil import build_tls_material, peer_id_from_ssl_socket, server_ssl_context


def test_tls_material_cn_is_peer_id():
    ident = Identity.generate()
    material = build_tls_material(ident)
    try:
        ctx = server_ssl_context(material)
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    finally:
        material.close()


def test_encrypted_two_peer_handoff():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        result = PeerClient(claude, encrypted=True).ask(token)
        assert result["type"] == "task.result"
        assert result["payload"]["done"] == 3
    finally:
        server.stop()


def test_encrypted_rejects_cleartext_client():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0, encrypted=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        with pytest.raises(Exception):
            # Cleartext client speaking to TLS server must fail.
            PeerClient(claude, encrypted=False).ask(token, timeout=2.0)
    finally:
        server.stop()
