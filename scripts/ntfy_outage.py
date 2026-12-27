"""Restart, cache expiry and envelope expiry checks for an isolated ntfy server."""
import argparse
import json
import pathlib
import secrets
import time
import urllib.request

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import (InboxJournal, _box_key, _new_file, canonical,
                               descriptor, seal)


def cached_envelopes(transport, topic):
    with transport.opener.open(transport._url(topic) + "/json?poll=1&since=all", timeout=5) as response:
        data = response.read(1048577)
    if len(data) > 1048576:
        raise ValueError("oversized response")
    return [json.loads(e["message"]) for e in map(json.loads, data.splitlines())
            if e.get("event") == "message"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("before", "after", "expired"))
    args = parser.parse_args()
    root = pathlib.Path("/state")
    transport = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    for _ in range(50):
        try:
            with transport.opener.open(transport.origin + "/v1/health", timeout=2):
                break
        except OSError:
            time.sleep(0.2)
    else:
        raise RuntimeError("ntfy unavailable")
    if args.phase == "before":
        a, b = Identity.generate(), Identity.generate()
        ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        a.save(root / "a.json")
        b.save(root / "b.json")
        _new_file(root / "a-box.json", {"private_key": ka.private_bytes_raw().hex()}, private=True)
        _new_file(root / "b-box.json", {"private_key": kb.private_bytes_raw().hex()}, private=True)
        da, db = descriptor(a, ka), descriptor(b, kb)
        topic = "latch-outage-" + secrets.token_hex(16)
        envelope = seal(a, db, b.peer_id, "synthetic request")
        _new_file(root / "probe.json", {"topic": topic, "envelope": envelope}, private=True)
        transport.publish(topic, envelope, da)
        assert len(transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(root / "b-inbox.db"))) == 1
        print("Before restart: message stored and processed")
        return
    a, b = Identity.load(root / "a.json"), Identity.load(root / "b.json")
    ka, kb = _box_key(root / "a-box.json"), _box_key(root / "b-box.json")
    da, db = descriptor(a, ka), descriptor(b, kb)
    probe = json.loads((root / "probe.json").read_text())
    topic, envelope = probe["topic"], probe["envelope"]
    if args.phase == "after":
        assert envelope in cached_envelopes(transport, topic)
        transport.publish(topic, envelope, da)
        assert transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(root / "b-inbox.db")) == []
        expired = seal(a, db, b.peer_id, "expired synthetic request", now=int(time.time()) - 86401)
        # An untrusted publisher can submit expired data directly to ntfy.
        req = urllib.request.Request(transport._url(topic), data=canonical(expired),
                                     headers={"Content-Type": "text/plain"}, method="POST")
        with transport.opener.open(req, timeout=5):
            pass
        assert transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(root / "b-inbox.db")) == []
        ack = seal(b, da, a.peer_id, json.dumps({"type": "latch.ack.v1", "in_reply_to": envelope["id"]}))
        transport.publish(topic, ack, db)
        received = transport.receive(topic, a, ka, {b.peer_id: db}, InboxJournal(root / "a-inbox.db"))
        assert len(received) == 1 and json.loads(received[0].text)["in_reply_to"] == envelope["id"]
        print("After restart: cache survived, duplicate and expired envelope rejected, signed ACK verified")
    else:
        assert cached_envelopes(transport, topic) == []
        # The sender retained the envelope and can retry while it remains valid.
        transport.publish(topic, envelope, da)
        assert transport.receive(topic, b, kb, {a.peer_id: da}, InboxJournal(root / "b-inbox.db")) == []
        print("After cache expiry: old events gone, retransmission accepted by ntfy, duplicate suppressed")


if __name__ == "__main__":
    main()
