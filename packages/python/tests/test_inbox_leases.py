"""Durable inbox leases and transport policy, shared with the Node runtime."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import subprocess
import time

import pytest

from latch.channel import Channel, pair, setup
from latch.secure_mail import canonical, seal, verify_envelope


def test_leases_survive_consumer_failure_and_cross_runtime(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    sender, receiver = Channel(a), Channel(b)
    packet = {"v": 1, "session": receiver.session, "kind": "typed", "label": "A",
              "body": {"type": "latch.message.v1", "body": {"text": "lease test"}}, "reply": None}
    env = seal(sender.identity, receiver.public, receiver.identity.peer_id, json.dumps(packet))
    with receiver.connect() as db:
        db.execute("INSERT INTO incoming(id,envelope) VALUES(?,?)", (env["id"], canonical(env).decode()))
    lease = receiver.claim_inbox(60, 1)[0]
    assert receiver.claim_inbox() == []
    assert receiver.inbox() == []
    with pytest.raises(ValueError):
        receiver.complete_inbox(env["id"], "0" * 64)
    with receiver.connect() as db:
        db.execute("UPDATE inbox_claims SET until=?", (int(time.time()) - 1,))
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    claimed = json.loads(subprocess.check_output(
        ["node", str(cli), "--state", str(b), "inbox-claim", "--seconds", "60"], text=True))["messages"][0]
    assert claimed["id"] == lease["id"] and claimed["token"] != lease["token"]
    with pytest.raises(ValueError):
        receiver.complete_inbox(env["id"], lease["token"])
    assert receiver.complete_inbox(env["id"], claimed["token"])["status"] == "completed"
    assert receiver.claim_inbox() == []


def test_node_completes_python_lease(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    sender, receiver = Channel(a), Channel(b)
    packet = {"v": 1, "session": receiver.session, "kind": "message", "label": "A",
              "body": "test", "reply": None}
    env = seal(sender.identity, receiver.public, receiver.identity.peer_id, json.dumps(packet))
    with receiver.connect() as db:
        db.execute("INSERT INTO incoming(id,envelope) VALUES(?,?)", (env["id"], canonical(env).decode()))
    lease = receiver.claim_inbox()[0]
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    result = subprocess.run(["node", str(cli), "--state", str(b), "inbox-complete"],
                            input=json.dumps({"id": lease["id"], "token": lease["token"]}),
                            capture_output=True, text=True, check=True)
    assert json.loads(result.stdout)["status"] == "completed"
    assert receiver.claim_inbox() == []


def test_signed_envelope_rejects_mutated_fields(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    sender, receiver = Channel(a), Channel(b)
    from latch.secure_mail import open_envelope
    env = seal(sender.identity, receiver.public, receiver.identity.peer_id, "test")
    for field, replacement in {
        "sender": "0" * 64, "recipient": "0" * 64, "signature": "00" * 64,
        "ciphertext": "A" + env["ciphertext"][1:] if env["ciphertext"][0] != "A" else "B" + env["ciphertext"][1:],
        "expires": env["expires"] + 1, "created": env["created"] - 1, "v": 2,
    }.items():
        with pytest.raises((ValueError, TypeError)):
            open_envelope({**env, field: replacement}, sender.public, receiver.identity, receiver.box)

    rng = random.Random(9180)
    for _ in range(100):
        field = rng.choice(("signature", "ciphertext", "sender", "recipient"))
        original = env[field]
        index = rng.randrange(len(original))
        replacement = "0" if original[index] != "0" else "1"
        mutated = original[:index] + replacement + original[index + 1:]
        with pytest.raises((ValueError, TypeError)):
            verify_envelope({**env, field: mutated}, sender.public)


def test_concurrent_claim_has_one_owner(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    sender, receiver = Channel(a), Channel(b)
    packet = {"v": 1, "session": receiver.session, "kind": "message", "label": "A",
              "body": "concurrent", "reply": None}
    env = seal(sender.identity, receiver.public, receiver.identity.peer_id, json.dumps(packet))
    with receiver.connect() as db:
        db.execute("INSERT INTO incoming(id,envelope) VALUES(?,?)", (env["id"], canonical(env).decode()))
    with ThreadPoolExecutor(max_workers=8) as pool:
        claims = list(pool.map(lambda _: receiver.claim_inbox(60, 1), range(8)))
    assert sum(len(batch) for batch in claims) == 1


def test_transport_policy_fails_closed(tmp_path):
    root = tmp_path / "a"
    setup(root, "A")
    (root / "privacy.json").write_text(json.dumps({"v": 1, "allowed_routes": ["iroh"]}))
    with pytest.raises(ValueError):
        Channel(root)
    (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh", "ntfy"]}))
    with pytest.raises(ValueError):
        Channel(root)
    (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh"]}))
    assert Channel(root).transport.routes == ["iroh"]
    (root / "privacy.json").write_text("{broken")
    with pytest.raises(ValueError):
        Channel(root)


def test_policy_cannot_be_bypassed_with_custom_transport(tmp_path):
    root = tmp_path / "a"
    setup(root, "A")
    (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh"]}))
    (root / "privacy.json").write_text(json.dumps({"v": 1, "allowed_routes": ["iroh"]}))
    from latch.ntfy_transport import NtfyTransport
    with pytest.raises(ValueError):
        Channel(root, NtfyTransport())


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX symlink permissions")
def test_dangling_policy_and_database_symlinks_fail_closed(tmp_path):
    from latch.secure_mail import _private_database
    root = tmp_path / "a"
    setup(root, "A")
    (root / "privacy.json").symlink_to(root / "missing-policy")
    with pytest.raises(ValueError):
        Channel(root)
    link = tmp_path / "database.sqlite"
    link.symlink_to(tmp_path / "missing-database")
    with pytest.raises(ValueError):
        _private_database(link)
