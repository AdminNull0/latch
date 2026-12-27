import json
from pathlib import Path
import subprocess
import sys
import uuid

from latch.identity import Identity
from latch.mailbox import Mailbox, SCOPES
from latch.peer import PeerServer


def test_skill_consumes_real_scoped_mailbox(tmp_path):
    script = Path(__file__).resolve().parents[3] / "skills/latch-agent/scripts/latch_agent.py"
    sender, recipient, server_id = (Identity.generate() for _ in range(3))
    sender.save(tmp_path / "sender.json")
    recipient.save(tmp_path / "recipient.json")
    mailbox = Mailbox(tmp_path / "mail.db", {sender.peer_id: list(SCOPES), recipient.peer_id: list(SCOPES)})
    server = PeerServer(server_id, task_scopes=SCOPES, authorize=mailbox.authorize, on_task=mailbox.handle)
    server.start()
    try:
        for name, peer in (("sender", sender), ("recipient", recipient)):
            token = server.invite(advertise_host="127.0.0.1", subject_peer_id=peer.peer_id, scopes=list(SCOPES))
            (tmp_path / (name + ".invite")).write_text(token, encoding="ascii")

        def call(name, task, args, *, allow=False, expected=None, invite=None):
            command = [sys.executable, str(script), "--identity", str(tmp_path / (name + ".json")),
                       "--invite-file", str(tmp_path / ((invite or name) + ".invite")),
                       "--expected-peer-id", expected or server_id.peer_id, "--task", task]
            if allow:
                command.append("--allow-write")
            result = subprocess.run(command, input=json.dumps(args), text=True, capture_output=True, timeout=15)
            assert not result.stderr
            return result.returncode, json.loads(result.stdout)

        message = {"to": recipient.peer_id, "body": "Agent handoff", "key": str(uuid.uuid4())}
        code, result = call("sender", "mail.send", message)
        assert code == 3 and result["error"] == "write_authorization_required"
        code, result = call("sender", "mail.send", message, allow=True)
        assert code == 0 and result["payload"]["status"] == "accepted"
        message_id = result["payload"]["id"]
        code, result = call("sender", "mail.send", message, allow=True)
        assert code == 0 and result["payload"]["status"] == "duplicate"
        code, result = call("recipient", "mail.read", {"id": message_id})
        assert code == 0 and result["payload"]["body"] == "Agent handoff"
        code, result = call("sender", "mail.read", {"id": message_id})
        assert code == 0 and result["payload"]["status"] == "not_found"
        code, result = call("recipient", "mail.ack", {"id": message_id})
        assert code == 3
        code, result = call("recipient", "mail.ack", {"id": message_id}, allow=True)
        assert code == 0 and result["payload"]["status"] == "acknowledged"
        code, result = call("recipient", "mail.list", {"limit": 999})
        assert code == 2 and result["error"] == "invalid_arguments"
        code, result = call("recipient", "mail.list", {}, expected=sender.peer_id)
        assert code == 3 and result["error"] == "peer_mismatch"
        code, result = call("recipient", "mail.list", {}, invite="sender")
        assert code == 3 and result["error"] == "peer_mismatch"
    finally:
        server.stop()
