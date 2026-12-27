import json
import os
import subprocess

from latch.identity import Identity
from latch.peer import PeerClient, PeerServer
from latch.policy import PolicyAuthority, PolicyClient, SCOPES
from latch.security import invite_fingerprint


def test_distributed_policy_revokes_live_sessions_and_shares_quota(tmp_path):
    authority_id, issuer, client, admin = (Identity.generate() for _ in range(4))
    authority = PolicyAuthority(tmp_path / "policy.db", requests_per_minute=3, admins=[admin.peer_id])
    service = PeerServer(authority_id, task_scopes=SCOPES, authorize=authority.authorize, on_task=authority.handle)
    service.start()
    issuer_invite = tmp_path / "issuer.invite"
    issuer_invite.write_text(service.invite(advertise_host="127.0.0.1", subject_peer_id=issuer.peer_id,
                                           scopes=["policy.decide"]))
    admin_token = service.invite(advertise_host="127.0.0.1", subject_peer_id=admin.peer_id, scopes=["policy.revoke"])
    policy = PolicyClient(issuer, issuer_invite, authority_id.peer_id)
    first, second = (PeerServer(issuer, distributed_policy=policy) for _ in range(2))
    first.start()
    second.start()
    try:
        token = first.invite(advertise_host="127.0.0.1", subject_peer_id=client.peer_id, scopes=["tool.echo"])
        other = second.invite(advertise_host="127.0.0.1", subject_peer_id=client.peer_id, scopes=["tool.echo"])
        peer = PeerClient(client, expected_peer_id=issuer.peer_id)
        with peer.session(token) as session:
            assert session.ask(task="tool.echo")["type"] == "task.result"
            assert peer.ask(other, task="tool.echo")["type"] == "task.result"
            result = PeerClient(admin, task_scopes=SCOPES, expected_peer_id=authority_id.peer_id).ask(
                admin_token, task="policy.revoke", args={"issuer": issuer.peer_id, "fingerprint": invite_fingerprint(token)})
            assert result["payload"]["revoked"] is True
            assert session.ask(task="tool.echo")["payload"]["error"] == "access_denied"
            assert peer.ask(other, task="tool.echo")["type"] == "task.result"
            assert peer.ask(other, task="tool.echo")["payload"]["error"] == "access_denied"
        issuer_invite.unlink()
        assert peer.ask(other, task="tool.echo")["payload"]["error"] == "access_denied"
    finally:
        first.stop()
        second.stop()
        service.stop()


def test_policy_node_client_interop(tmp_path):
    if os.environ.get("LATCH_INTEROP") != "1":
        import pytest
        pytest.skip("requires Node in verification container")
    authority_id, issuer = Identity.generate(), Identity.generate()
    authority = PolicyAuthority(tmp_path / "policy.db")
    service = PeerServer(authority_id, task_scopes=SCOPES, authorize=authority.authorize, on_task=authority.handle)
    service.start()
    try:
        issuer.save(tmp_path / "identity.json")
        (tmp_path / "invite").write_text(service.invite(advertise_host="127.0.0.1", subject_peer_id=issuer.peer_id,
                                                       scopes=["policy.decide"]))
        context = {"issuer": issuer.peer_id, "subject": Identity.generate().peer_id,
                   "fingerprint": "a" * 64, "task": "tool.echo"}
        script = """
          import { Identity, createPolicyClient } from './packages/node/src/index.js';
          import { readFileSync } from 'node:fs';
          const x = JSON.parse(readFileSync(0, 'utf8'));
          const identity = Identity.load(x.identity);
          const decide = createPolicyClient({ identity, inviteFile: x.invite, expectedPeerId: x.authority });
          console.log(JSON.stringify(await decide(x.context)));
        """
        result = subprocess.run(["node", "--input-type=module", "-e", script],
                                input=json.dumps({"identity": str(tmp_path / "identity.json"),
                                                  "invite": str(tmp_path / "invite"), "authority": authority_id.peer_id,
                                                  "context": context}), text=True, capture_output=True, timeout=10, check=True)
        assert json.loads(result.stdout) is True
    finally:
        service.stop()
