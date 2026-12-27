from __future__ import annotations

import time

import pytest

from latch.identity import Identity, InviteError, create_invite, verify_invite


def test_generate_and_roundtrip(tmp_path):
    a = Identity.generate()
    path = tmp_path / "identity.json"
    a.save(path)
    b = Identity.load(path)
    assert a.peer_id == b.peer_id
    assert len(a.peer_id) == 64
    with pytest.raises(FileExistsError):
        Identity.generate().save(path)
    assert Identity.load(path).peer_id == a.peer_id


def test_invite_ok_and_rejects():
    host = Identity.generate()
    guest_scope = create_invite(host, host="127.0.0.1", port=18792, scopes=["session.read"])
    payload = verify_invite(guest_scope, required_scope="session.read")
    assert payload["peer_id"] == host.peer_id

    # Manipulated payload
    bad = guest_scope[:-4] + ("AAAA" if not guest_scope.endswith("AAAA") else "BBBB")
    with pytest.raises(InviteError):
        verify_invite(bad)

    # Expired
    expired = create_invite(host, host="127.0.0.1", port=18792, expires=int(time.time()) - 10)
    with pytest.raises(InviteError, match="token_expired"):
        verify_invite(expired)

    # Scope missing
    with pytest.raises(InviteError, match="scope_not_granted:file.write"):
        verify_invite(guest_scope, required_scope="file.write")

    # Wrong signer
    other = Identity.generate()
    foreign = create_invite(other, host="127.0.0.1", port=18792)
    # Re-sign check: verify still ok for other, but peer_id differs from host
    foreign_payload = verify_invite(foreign)
    assert foreign_payload["peer_id"] != host.peer_id
