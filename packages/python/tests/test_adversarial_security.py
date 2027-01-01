"""Deterministic adversarial regression tests using real cryptography and SQLite."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import random
import sqlite3
import time
import uuid

import pytest
from cryptography.exceptions import InvalidTag

from latch.channel import Channel, pair, setup
from latch.ratchet import RatchetStore
from latch.secure_mail import (
    MailStore, canonical, open_envelope, seal, verify_descriptor, verify_envelope,
)


@pytest.fixture
def peers(tmp_path):
    left, right = tmp_path / "left", tmp_path / "right"
    first = setup(left, "Left")
    second = setup(right, "Right", first, first["descriptor"]["peer_id"])
    pair(left, second, second["descriptor"]["peer_id"])
    a, b = Channel(left), Channel(right)
    return a, b


def ratchet(channel):
    pytest.importorskip("vodozemac", reason="requires the ratchet extra")
    return RatchetStore(channel.root / "ratchet", channel.identity, channel.box, channel.peer)


def test_descriptor_substitution_and_unknown_fields_rejected(peers):
    a, b = peers
    descriptor = a.public
    for changed in (
        {**descriptor, "encryption_key": b.public["encryption_key"]},
        {**descriptor, "signing_key": b.public["signing_key"]},
        {**descriptor, "signature": "00" * 64},
        {**descriptor, "extra": True},
        {**descriptor, "v": True},
        b.public,
    ):
        with pytest.raises(ValueError):
            verify_descriptor(changed, a.identity.peer_id)


def test_envelope_mutation_and_clock_boundaries(peers):
    a, b = peers
    now = int(time.time())
    envelope = seal(a.identity, b.public, b.identity.peer_id, "test", now=now)
    assert open_envelope(envelope, a.public, b.identity, b.box, now=now) == "test"
    verify_envelope(envelope, a.public, now=now + 86399)
    for when in (now - 61, now + 86400):
        with pytest.raises(ValueError):
            verify_envelope(envelope, a.public, now=when)
    for field, value in (
        ("v", True), ("id", str(uuid.uuid4())), ("created", now - 1),
        ("expires", now + 86399), ("sender", b.identity.peer_id),
        ("recipient", a.identity.peer_id), ("signature", "00" * 64),
        ("ciphertext", "!"), ("extra", 1),
    ):
        with pytest.raises((ValueError, TypeError)):
            verify_envelope({**envelope, field: value}, a.public, now=now)
    with pytest.raises((ValueError, InvalidTag)):
        open_envelope(envelope, a.public, a.identity, a.box, now=now)


def test_seeded_wire_mutations_rejected(peers):
    a, b = peers
    envelope = seal(a.identity, b.public, b.identity.peer_id, "mutation corpus")
    rng = random.Random(91809421)
    for _ in range(512):
        field = rng.choice(("signature", "ciphertext", "sender", "recipient", "id"))
        original = envelope[field]
        i = rng.randrange(len(original))
        replacement = "0" if original[i] != "0" else "1"
        mutated = original[:i] + replacement + original[i + 1:]
        with pytest.raises((ValueError, TypeError)):
            verify_envelope({**envelope, field: mutated}, a.public)


def test_concurrent_replay_has_one_persisted_delivery(peers):
    a, b = peers
    sender, receiver = ratchet(a), ratchet(b)
    session = sender.start(receiver.offer())
    envelope = sender.send(session, "concurrent replay")
    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(lambda _: receiver.receive(envelope), range(24)))
    assert ids == [envelope["id"]] * 24
    assert [item["id"] for item in receiver.pending()] == [envelope["id"]]
    with receiver._db() as db:
        assert db.execute("SELECT count(*) FROM receipts").fetchone()[0] == 1
    receiver.complete(envelope["id"])
    assert ratchet(b).pending() == []


def test_signed_conflicting_id_and_invalid_olm_do_not_advance_state(peers):
    a, b = peers
    sender, receiver = ratchet(a), ratchet(b)
    session = sender.start(receiver.offer())
    first = sender.send(session, "first")
    receiver.receive(first)
    second = sender.send(session, "second")
    packet = json.loads(open_envelope(second, a.public, b.identity, b.box))
    with receiver._db() as db:
        before = db.execute("SELECT session FROM sessions WHERE id=?", (session,)).fetchone()[0]
    conflict = seal(a.identity, b.public, b.identity.peer_id, canonical(packet).decode(),
                    message_id=first["id"])
    with pytest.raises(ValueError, match="conflicting"):
        receiver.receive(conflict)
    rng = random.Random(8032)
    for _ in range(64):
        corrupt = {**packet, "message": base64.b64encode(rng.randbytes(32)).decode()}
        signed = seal(a.identity, b.public, b.identity.peer_id, canonical(corrupt).decode())
        with pytest.raises(ValueError):
            receiver.receive(signed)
    with receiver._db() as db:
        after = db.execute("SELECT session FROM sessions WHERE id=?", (session,)).fetchone()[0]
        assert after == before
        assert db.execute("SELECT count(*) FROM inbox").fetchone()[0] == 1
    assert receiver.receive(second) == second["id"]
    assert [item["text"] for item in receiver.pending()] == ["first", "second"]


def test_forged_and_unknown_receipts_cannot_acknowledge(peers):
    a, b = peers
    sender, receiver = ratchet(a), ratchet(b)
    session = sender.start(receiver.offer())
    envelope = sender.send(session, "receipt test")
    receiver.receive(envelope)
    receipt = receiver.receipt_queue()[0][1]
    with pytest.raises(ValueError):
        sender.accept_ack({**receipt, "signature": "00" * 64})
    unknown = seal(b.identity, a.public, a.identity.peer_id,
                   canonical({"type": "latch.olm.ack.v1", "id": str(uuid.uuid4())}).decode())
    with pytest.raises(ValueError, match="unknown"):
        sender.accept_ack(unknown)
    assert sender.status(envelope["id"])["receipt"] == "pending"
    assert sender.accept_ack(receipt) == envelope["id"]
    assert sender.accept_ack(receipt) == envelope["id"]
    assert sender.status(envelope["id"])["receipt"] == "received"


def test_nonce_replay_is_atomic_under_concurrency(tmp_path):
    store = MailStore(tmp_path / "mail.sqlite")
    now = int(time.time())
    def consume(_):
        try:
            store.consume_nonce("peer", "nonce", now, now)
            return True
        except sqlite3.IntegrityError:
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(consume, range(24))) == 1


def test_mailbox_ack_cannot_remove_another_recipients_message(peers, tmp_path):
    a, b = peers
    store = MailStore(tmp_path / "mail.sqlite")
    envelope = seal(a.identity, b.public, b.identity.peer_id, "owned message")
    seq = store.put(envelope)
    assert store.put(envelope) == seq
    with pytest.raises(ValueError):
        store.ack(a.identity.peer_id, seq)
    assert len(store.poll(b.identity.peer_id, 0, 20)) == 1
    store.ack(b.identity.peer_id, seq)
    assert store.poll(b.identity.peer_id, 0, 20) == []
