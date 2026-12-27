import json
import os
import subprocess
import sys
import time
import uuid

import pytest

from latch.identity import Identity, InviteError
from latch.mailbox import SCOPES
from latch.peer import PeerClient


def test_self_hosted_mailbox_and_live_revocation(tmp_path):
    sender, recipient = Identity.generate(), Identity.generate()
    sender.save(tmp_path / "sender.json")
    recipient.save(tmp_path / "recipient.json")
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({sender.peer_id: list(SCOPES), recipient.peer_id: list(SCOPES)}))
    invites = tmp_path / "invites"
    revocations = tmp_path / "revocations.db"
    process = subprocess.Popen([
        sys.executable, "-m", "latch.mailbox", "serve", "--identity", str(tmp_path / "server.json"),
        "--clients", str(clients), "--database", str(tmp_path / "mailbox.db"),
        "--revocations", str(revocations), "--invites-dir", str(invites), "--port", "0",
        "--max-messages", "1",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 15
        while not (invites / "server.json").exists():
            if process.poll() is not None:
                raise AssertionError(process.communicate()[1])
            if time.monotonic() > deadline:
                raise AssertionError("mailbox startup timeout")
            time.sleep(0.05)
        server_id = json.loads((invites / "server.json").read_text())["peer_id"]
        sender_token = (invites / (sender.peer_id + ".invite")).read_text().strip()
        recipient_token = (invites / (recipient.peer_id + ".invite")).read_text().strip()
        send = PeerClient(sender, task_scopes=SCOPES, expected_peer_id=server_id)
        receive = PeerClient(recipient, task_scopes=SCOPES, expected_peer_id=server_id)
        args = {"to": recipient.peer_id, "body": "handoff", "key": str(uuid.uuid4())}
        result = send.ask(sender_token, task="mail.send", args=args)["payload"]
        assert result["status"] == "accepted"
        message_id = result["id"]
        assert send.ask(sender_token, task="mail.send", args=args)["payload"]["status"] == "duplicate"
        assert send.ask(sender_token, task="mail.send", args={**args, "body": "changed"})["payload"]["status"] == "conflict"
        assert send.ask(sender_token, task="mail.send", args={**args, "key": str(uuid.uuid4())})["payload"]["status"] == "capacity_exceeded"
        assert send.ask(sender_token, task="mail.read", args={"id": message_id})["payload"]["status"] == "not_found"
        assert receive.ask(recipient_token, task="mail.list", args={"limit": 1})["payload"]["messages"][0]["id"] == message_id
        assert receive.ask(recipient_token, task="mail.read", args={"id": message_id})["payload"]["body"] == "handoff"
        if os.environ.get("LATCH_INTEROP") == "1":
            node_request = {"serverId": server_id, "token": recipient_token, "task": "mail.read",
                            "args": {"id": message_id}}
            node = subprocess.run(["node", "scripts/interop_peer.mjs", "mailbox", str(tmp_path / "recipient.json")],
                                  input=json.dumps(node_request) + "\n", text=True, capture_output=True,
                                  timeout=15, check=True)
            assert json.loads(node.stdout)["payload"]["body"] == "handoff"
        assert receive.ask(recipient_token, task="mail.ack", args={"id": message_id})["payload"]["status"] == "acknowledged"
        assert receive.ask(recipient_token, task="mail.list", args={"limit": 999})["payload"]["error"] == "access_denied"
        revoked = subprocess.run([sys.executable, "-m", "latch.cli", "revoke", "--db", str(revocations)],
                                 input=sender_token, text=True, capture_output=True, timeout=10, check=True)
        assert json.loads(revoked.stdout)["status"] == "revoked"
        with pytest.raises((InviteError, ConnectionError, OSError)):
            send.ask(sender_token, task="mail.list")
    finally:
        process.terminate()
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
