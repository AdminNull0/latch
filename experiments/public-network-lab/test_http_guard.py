import hashlib
import hmac
import secrets
import time
import unittest

from http_guard import Guard, signed_header


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.guard = Guard(self.key)

    def test_valid_once(self):
        header = signed_header(self.key, "/1024")
        self.assertTrue(self.guard.authorize("/1024", header))
        self.assertFalse(self.guard.authorize("/1024", header))

    def test_wrong_key_and_path(self):
        self.assertFalse(self.guard.authorize("/1024", signed_header(secrets.token_bytes(32), "/1024")))
        self.assertFalse(self.guard.authorize("/4096", signed_header(self.key, "/1024")))

    def test_expired_and_malformed(self):
        stamp, nonce = str(int(time.time()) - 60), secrets.token_hex(16)
        msg = f"GET\n/1024\n{stamp}\n{nonce}".encode()
        sig = hmac.new(self.key, msg, hashlib.sha256).hexdigest()
        self.assertFalse(self.guard.authorize("/1024", f"{stamp}:{nonce}:{sig}"))
        self.assertFalse(self.guard.authorize("/1024", "bad"))


if __name__ == "__main__":
    unittest.main()
