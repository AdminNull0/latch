"""Real Olm ratchet tests; no simulated cryptography."""
import json
import base64
import random
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import time
import urllib.request

import pytest

pytest.importorskip("vodozemac")
from latch.channel import Channel, pair, setup
from latch.ratchet import RatchetStore
from latch.ntfy_transport import NtfyTransport


def stores(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    left, right = Channel(a), Channel(b)
    def store(c):
        return RatchetStore(c.root / "ratchet", c.identity, c.box, c.peer)
    return left, right, store


def test_real_ratchet_restart_reorder_replay_and_reply(tmp_path):
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    offer = b.offer()
    with pytest.raises(ValueError):
        a.start({**offer, "prekey": "invalid"})
    sid = a.start(offer)
    one, two = a.send(sid, "first"), a.send(sid, "second")
    # New store instances exercise encrypted persisted session state.
    b = store(right)
    assert b.receive(two) == two["id"]
    assert b.receive(one) == one["id"]
    receipts = dict(b.receipt_queue())
    assert a.accept_ack(receipts[one["id"]]) == one["id"]
    assert a.status(one["id"])["receipt"] == "received"
    with pytest.raises(ValueError):
        a.accept_ack({**receipts[one["id"]], "signature": "00" * 64})
    assert b.receive(one) == one["id"]
    assert len(b.pending()) == 2
    b.complete(one["id"])
    assert [m["text"] for m in b.pending()] == ["second"]
    reply = b.send(sid, "reply")
    assert a.receive(reply) == reply["id"]
    followup = store(left).send(sid, "after DH ratchet")
    assert b.receive(followup) == followup["id"]
    assert b.pending()[-1]["text"] == "after DH ratchet"
    assert a.envelope(one["id"]) == one
    assert b"after DH ratchet" not in (right.root / "ratchet/ratchet.sqlite").read_bytes()
    with pytest.raises(ValueError):
        b.receive({**one, "signature": "00" * 64})


def test_offer_is_bound_and_expires(tmp_path):
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    offer = b.offer()
    with pytest.raises(ValueError):
        b.start(offer)
    with pytest.raises(ValueError):
        a.start({**offer, "expires": int(time.time()) - 1})
    a.start(offer)
    with pytest.raises(Exception):
        a.start(offer)


def test_node_adapter_uses_same_store(tmp_path):
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    sid = a.start(b.offer())
    root = Path(__file__).resolve().parents[2] / "node/src/ratchet-cli.js"
    import os, sys
    env = {**os.environ, "LATCH_PYTHON": sys.executable}
    result = subprocess.run(["node", str(root), "--state", str(left.root), "send", sid],
                            input="from node", text=True, capture_output=True, env=env, check=True)
    mid = json.loads(result.stdout)["id"]
    b.receive(a.envelope(mid))
    assert b.pending()[0]["text"] == "from node"


@pytest.mark.skipif(not shutil.which("ntfy"), reason="requires ntfy binary")
def test_real_ntfy_transport_with_signed_receipt(tmp_path):
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    server = subprocess.Popen(["ntfy", "serve", "--listen-http", f"127.0.0.1:{port}",
                               "--cache-file", str(tmp_path / "ntfy.sqlite")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("ntfy exited")
            try:
                urllib.request.urlopen(origin + "/v1/health", timeout=1).close()
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("ntfy did not start")
        transport = NtfyTransport(origin, allow_local_http=True)
        topic = "ratchet-test"
        # A hostile public topic can contain deeply nested, invalid JSON.
        request = urllib.request.Request(origin + "/" + topic,
            data=("[" * 1500 + "]" * 1500).encode(), method="POST")
        urllib.request.urlopen(request, timeout=5).close()
        sid = a.start(b.offer())
        envelope = a.send(sid, "private ratchet content")
        transport.publish(topic, envelope, left.public)
        transport.publish(topic, envelope, left.public)
        events = transport.read_envelopes(topic, right.identity.peer_id, {left.identity.peer_id: left.public})
        assert len(events) == 2
        for event in events:
            b.receive(event)
        assert len(b.pending()) == 1
        for mid, receipt in b.receipt_queue():
            transport.publish(topic, receipt, right.public)
            b.receipt_published(mid)
        for event in transport.read_envelopes(topic, left.identity.peer_id, {right.identity.peer_id: right.public}):
            a.accept_ack(event)
        assert a.status(envelope["id"])["receipt"] == "received"
        # Control traffic must still work when legacy application messages are held.
        left.transport = right.transport = transport
        left.start(60)
        right.start(60)
        with left.connect() as db:
            for _ in range(25):
                left._queue(db, "message", "held legacy message")
        for channel in (left, right):
            (channel.root / "ratchet-required").touch()
        workers = [threading.Thread(target=c.run, kwargs={"interval": 1}) for c in (left, right)]
        for worker in workers:
            worker.start()
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not all(c.status()["features"] for c in (left, right)):
                time.sleep(.2)
            assert all(c.status()["features"] for c in (left, right))
            left.close()
            for worker in workers:
                worker.join(timeout=15)
            assert all(not worker.is_alive() for worker in workers)
            with left.connect() as db:
                assert db.execute("SELECT count(*) FROM outgoing WHERE kind='message' AND attempts=0").fetchone()[0] == 25
        finally:
            for channel in (left, right):
                channel.stop()
            for worker in workers:
                worker.join(timeout=15)
    finally:
        server.terminate()
        server.wait(timeout=5)


def test_required_mode_rejects_legacy_send(tmp_path):
    left, _, _ = stores(tmp_path)
    (left.root / "ratchet-required").touch()
    with pytest.raises(PermissionError):
        left.send("legacy")
    with pytest.raises(PermissionError):
        left.send_legacy("legacy")
    with pytest.raises(PermissionError):
        left.submit_task("tool.echo", {}, authorized=True)
    with pytest.raises(PermissionError):
        left.inbox()
    with pytest.raises(PermissionError):
        left.claim_inbox()
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    for command in ("inbox", "inbox-claim"):
        result = subprocess.run(["node", str(cli), "--state", str(left.root), command], capture_output=True)
        assert result.returncode != 0


def test_expired_receipts_do_not_block_and_prune_preserves_pending(tmp_path):
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    sid = a.start(b.offer())
    first, second = a.send(sid, "first"), a.send(sid, "second")
    b.receive(first)
    b.receive(second)
    with b._db() as db:
        receipt = json.loads(db.execute("SELECT envelope FROM receipts WHERE id=?", (first["id"],)).fetchone()[0])
        receipt["expires"] = int(time.time()) - 1
        db.execute("UPDATE receipts SET envelope=? WHERE id=?", (json.dumps(receipt), first["id"]))
        db.execute("UPDATE inbox SET expires=?", (int(time.time()) - 1,))
    assert [mid for mid, _ in b.receipt_queue()] == [second["id"]]
    assert b.prune()["receipts"] == 1
    assert len(b.pending()) == 2  # Unprocessed content is never pruned.
    b.complete(first["id"])
    assert b.prune()["inbox"] == 1
    assert {r["id"] for r in a.outbox()} == {first["id"], second["id"]}


def test_invalid_signed_olm_packet_does_not_advance_session(tmp_path):
    from latch.secure_mail import canonical, open_envelope, seal
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    sid = a.start(b.offer())
    valid = a.send(sid, "valid")
    packet = json.loads(open_envelope(valid, left.public, right.identity, right.box))
    packet["message"] = "AAAA"
    malformed = seal(left.identity, right.public, right.identity.peer_id, canonical(packet).decode())
    with pytest.raises(ValueError):
        b.receive(malformed)
    assert b.receive(valid) == valid["id"]
    assert len(b.pending()) == 1


def test_seeded_adversarial_olm_inputs_do_not_corrupt_session(tmp_path):
    from latch.secure_mail import canonical, open_envelope, seal
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    sid = a.start(b.offer())
    valid = a.send(sid, "survives malformed traffic")
    packet = json.loads(open_envelope(valid, left.public, right.identity, right.box))
    rng = random.Random(9180)
    for _ in range(128):
        raw = rng.randbytes(rng.randint(1, 128))
        malformed = {**packet, "message": base64.b64encode(raw).decode()}
        envelope = seal(left.identity, right.public, right.identity.peer_id, canonical(malformed).decode())
        with pytest.raises(ValueError):
            b.receive(envelope)
    assert b.receive(valid) == valid["id"]
    assert [item["text"] for item in b.pending()] == ["survives malformed traffic"]


def test_current_ratchet_state_cannot_decrypt_consumed_message(tmp_path):
    import base64
    import vodozemac
    from latch.secure_mail import open_envelope
    left, right, store = stores(tmp_path)
    a, b = store(left), store(right)
    sid = a.start(b.offer())
    first = a.send(sid, "past message")
    b.receive(first)
    # Simulate access to the recipient's current state and the outer HPKE key.
    packet = json.loads(open_envelope(first, left.public, right.identity, right.box))
    with b._db() as db:
        row = db.execute("SELECT session,account FROM sessions WHERE id=?", (sid,)).fetchone()
    assert row["account"] is None
    current = vodozemac.Session.from_pickle(row["session"], b.key)
    old = vodozemac.AnyOlmMessage.from_parts(packet["kind"], base64.b64decode(packet["message"]))
    with pytest.raises(vodozemac.OlmDecryptionException):
        current.decrypt(old)
