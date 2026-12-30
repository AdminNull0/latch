"""Small fail-closed guard for the temporary synthetic HTTP probes."""
import hashlib
import hmac
from http.server import ThreadingHTTPServer
import secrets
import threading
import time


def signed_header(key, path):
    stamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    message = f"GET\n{path}\n{stamp}\n{nonce}".encode()
    return ":".join((stamp, nonce, hmac.new(key, message, hashlib.sha256).hexdigest()))


class Guard:
    def __init__(self, key):
        self.key = key
        self.seen = {}
        self.lock = threading.Lock()

    def authorize(self, path, header):
        try:
            stamp, nonce, signature = header.split(":")
            now = int(time.time())
            if abs(now - int(stamp)) > 30 or len(nonce) != 32 or len(signature) != 64:
                return False
            bytes.fromhex(nonce)
            message = f"GET\n{path}\n{stamp}\n{nonce}".encode()
            expected = hmac.new(self.key, message, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return False
            with self.lock:
                self.seen = {k: v for k, v in self.seen.items() if v >= now - 60}
                if nonce in self.seen or len(self.seen) >= 32:
                    return False
                self.seen[nonce] = now
            return True
        except (ValueError, TypeError):
            return False


class BoundedServer(ThreadingHTTPServer):
    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(4)
        super().__init__(*args, **kwargs)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        return sock, address

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()
