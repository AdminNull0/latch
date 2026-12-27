"""Two-way encrypted ntfy smoke test. Public mode sends synthetic ciphertext."""
import argparse
import json
import secrets
import tempfile
import time
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import InboxJournal, canonical, descriptor, seal


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--public", action="store_true")
    mode.add_argument("--local", action="store_true")
    args = parser.parse_args()
    origin = "https://ntfy.sh" if args.public else "http://127.0.0.1:8080"
    if args.local:
        for _ in range(50):
            try:
                with urllib.request.urlopen(origin + "/v1/health", timeout=2):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("local ntfy did not become ready")
    transport = NtfyTransport(origin, allow_local_http=args.local)
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    topic = "latch-test-" + secrets.token_hex(16)
    def wait_for(identity, key, trusted, journal):
        for delay in (0, 2, 5, 8):
            if delay:
                time.sleep(delay)
            messages = transport.receive(topic, identity, key, trusted, journal)
            if messages:
                return messages
        # Report only counts and lengths. Never print topic names or payloads.
        with transport.opener.open(transport._url(topic) + "/json?poll=1&since=all", timeout=10) as response:
            events = [json.loads(line) for line in response.read(1024 * 1024).splitlines()]
        print(json.dumps({"cached_events": len(events),
                          "message_lengths": [len(e.get("message", "")) for e in events if e.get("event") == "message"]}))
        return []
    with tempfile.TemporaryDirectory() as tmp:
        ja, jb = InboxJournal(Path(tmp) / "a.db"), InboxJournal(Path(tmp) / "b.db")
        if args.local:
            forged = seal(a, db, b.peer_id, "forged local test")
            forged["signature"] = "00" * 64
            request = urllib.request.Request(transport._url(topic), data=canonical(forged),
                                             headers={"Content-Type": "text/plain"}, method="POST")
            with transport.opener.open(request, timeout=10):
                pass
        transport.send(topic, a, da, db, b.peer_id, "synthetic request")
        received = wait_for(b, kb, {a.peer_id: da}, jb)
        assert len(received) == 1 and received[0].text == "synthetic request"
        assert transport.receive(topic, b, kb, {a.peer_id: da}, jb) == []
        transport.send(topic, b, db, da, a.peer_id, "synthetic response")
        reply = wait_for(a, ka, {b.peer_id: db}, ja)
        assert len(reply) == 1 and reply[0].text == "synthetic response"
        assert transport.receive(topic, a, ka, {b.peer_id: db}, ja) == []
    print(json.dumps({"transport": "ntfy.sh" if args.public else "local ntfy",
                      "two_way_delivery": True, "signature_and_decryption": True,
                      "duplicate_suppression": True, "identities": "disposable"}))


if __name__ == "__main__":
    main()
