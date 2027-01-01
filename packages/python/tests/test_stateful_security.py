"""Generated operation sequences against real persisted Olm sessions."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

pytest.importorskip("hypothesis", reason="requires the security-test extra")
pytest.importorskip("vodozemac", reason="requires the ratchet extra")
from hypothesis import given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from latch.channel import Channel, pair, setup
from latch.ratchet import RatchetStore
from latch.secure_mail import verify_envelope


class RatchetMachine(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.temp = TemporaryDirectory()
        root = Path(self.temp.name)
        first = setup(root / "a", "A")
        second = setup(root / "b", "B", first, first["descriptor"]["peer_id"])
        pair(root / "a", second, second["descriptor"]["peer_id"])
        self.channels = [Channel(root / "a"), Channel(root / "b")]
        self.restart()
        self.session = self.stores[0].start(self.stores[1].offer())
        first = self.stores[0].send(self.session, "initial")
        self.stores[1].receive(first)
        self.stores[1].complete(first["id"])
        self.records = []

    def restart(self):
        self.stores = [RatchetStore(c.root / "ratchet", c.identity, c.box, c.peer)
                       for c in self.channels]

    @precondition(lambda self: len(self.records) < 30)
    @rule(side=st.integers(0, 1), text=st.text(alphabet="abcXYZ 012é", min_size=1, max_size=32))
    def send(self, side, text):
        env = self.stores[side].send(self.session, text)
        self.records.append({"side": side, "text": text, "env": env, "delivered": False,
                             "completed": False, "acked": False})

    @precondition(lambda self: bool(self.records))
    @rule(index=st.integers(0, 1000))
    def deliver_or_replay(self, index):
        r = self.records[index % len(self.records)]
        assert self.stores[1 - r["side"]].receive(r["env"]) == r["env"]["id"]
        r["delivered"] = True

    @precondition(lambda self: any(r["delivered"] for r in self.records))
    @rule(index=st.integers(0, 1000))
    def acknowledge(self, index):
        candidates = [r for r in self.records if r["delivered"]]
        r = candidates[index % len(candidates)]
        receiver = self.stores[1 - r["side"]]
        receipt = dict(receiver.receipt_queue()).get(r["env"]["id"])
        # The initial handshake also has a receipt, but every generated message
        # remains due because this model does not mark receipts published.
        assert receipt is not None
        assert self.stores[r["side"]].accept_ack(receipt) == r["env"]["id"]
        r["acked"] = True

    @precondition(lambda self: any(r["delivered"] for r in self.records))
    @rule(index=st.integers(0, 1000))
    def complete(self, index):
        candidates = [r for r in self.records if r["delivered"]]
        r = candidates[index % len(candidates)]
        self.stores[1 - r["side"]].complete(r["env"]["id"])
        r["completed"] = True

    @precondition(lambda self: bool(self.records))
    @rule(index=st.integers(0, 1000))
    def reject_forged(self, index):
        r = self.records[index % len(self.records)]
        with pytest.raises(ValueError):
            self.stores[1 - r["side"]].receive({**r["env"], "signature": "00" * 64})

    @rule()
    def restart_stores(self):
        self.restart()

    @invariant()
    def durable_state_matches_model(self):
        for side, store in enumerate(self.stores):
            expected = {r["env"]["id"]: r["text"] for r in self.records
                        if r["side"] != side and r["delivered"] and not r["completed"]}
            assert {m["id"]: m["text"] for m in store.pending()} == expected
        for r in self.records:
            assert self.stores[r["side"]].status(r["env"]["id"])["receipt"] == (
                "received" if r["acked"] else "pending")

    def teardown(self):
        self.temp.cleanup()


TestRatchetMachine = RatchetMachine.TestCase
TestRatchetMachine.settings = settings(max_examples=25, stateful_step_count=35,
                                       deadline=None, database=None, derandomize=True)


@settings(max_examples=200, deadline=None, database=None, derandomize=True)
@given(st.binary(max_size=256))
def test_arbitrary_wire_bytes_are_rejected(raw):
    # A parser boundary must reject malformed input without unexpected exceptions.
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        return
    with pytest.raises((ValueError, TypeError)):
        verify_envelope(value, {})
