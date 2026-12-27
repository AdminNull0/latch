"""Regression tests for libtorrent's Python mutable-item binding."""
import unittest
from unittest.mock import Mock, patch

import libtorrent as lt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dht_smoke import EmptyMutableItem, verified_value
from peer import get


class UndefinedAlert:
    @property
    def item(self):
        raise RuntimeError("invalid type requested from entry [libtorrent:21]")


class MutableReplyTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw()
        self.salt = b"test-mailbox"
        value = '{"ok":true}'
        signed = (b"4:salt" + str(len(self.salt)).encode() + b":" + self.salt
                  + b"3:seqi1e1:v" + lt.bencode(value))
        self.item = {"key": self.public, "salt": self.salt, "seq": 1,
                     "value": value, "signature": self.key.sign(signed)}
        self.alert = Mock(item=self.item, seq=1)

    def test_empty_then_valid_reply(self):
        session = Mock()
        with patch("peer.iter_alerts", return_value=[UndefinedAlert(), self.alert]):
            value, seq = get(session, self.public, self.salt)
        self.assertEqual(value, {"ok": True})
        self.assertEqual(seq, 1)
        self.assertEqual(session.dht_get_mutable_item.call_count, 1)

    def test_empty_entries_are_unavailable(self):
        for alert in (UndefinedAlert(), Mock(item=None), Mock(item={})):
            with self.assertRaises(EmptyMutableItem):
                verified_value(alert, self.public, self.salt)

    def test_bad_signature_is_rejected(self):
        self.item["signature"] = bytes(64)
        with self.assertRaises(InvalidSignature):
            verified_value(self.alert, self.public, self.salt)

    def test_unrelated_errors_are_not_suppressed(self):
        class BrokenAlert:
            @property
            def item(self):
                raise RuntimeError("unexpected failure")
        with self.assertRaisesRegex(RuntimeError, "unexpected failure"):
            verified_value(BrokenAlert(), self.public, self.salt)


if __name__ == "__main__":
    unittest.main()
