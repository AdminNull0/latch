"""Smoke-test the installed mailbox image as its unprivileged runtime user."""

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

from latch.identity import Identity
from latch.mailbox import SCOPES
from latch.peer import PeerClient

root = Path("/data")
assert os.geteuid() != 0
sender, recipient = Identity.generate(), Identity.generate()
clients = root / "clients.json"
clients.write_text(json.dumps({sender.peer_id: list(SCOPES), recipient.peer_id: list(SCOPES)}))
invites = root / "invites"
process = subprocess.Popen([
    sys.executable, "-m", "latch.mailbox", "serve", "--identity", str(root / "server-identity.json"),
    "--clients", str(clients), "--database", str(root / "mailbox.db"),
    "--revocations", str(root / "revocations.db"), "--invites-dir", str(invites), "--port", "0",
], stdout=subprocess.DEVNULL)
try:
    deadline = time.monotonic() + 15
    while not (invites / "server.json").exists():
        if process.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("mailbox_startup_failed")
        time.sleep(0.05)
    server_id = json.loads((invites / "server.json").read_text())["peer_id"]
    tokens = [(invites / (peer.peer_id + ".invite")).read_text().strip() for peer in (sender, recipient)]
    clients = [PeerClient(peer, task_scopes=SCOPES, expected_peer_id=server_id) for peer in (sender, recipient)]
    result = clients[0].ask(tokens[0], task="mail.send",
                            args={"to": recipient.peer_id, "body": "smoke", "key": str(uuid.uuid4())})
    assert result["payload"]["status"] == "accepted"
    result = clients[1].ask(tokens[1], task="mail.read", args={"id": result["payload"]["id"]})
    assert result["payload"]["body"] == "smoke"
    print("MAILBOX_IMAGE_OK")
finally:
    process.terminate()
    process.wait(timeout=10)
