"""Isolated BEP 44 experiment using real libtorrent sessions and Latch envelopes."""
import hashlib
import json
import os
import time

import libtorrent as lt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.secure_mail import descriptor, open_envelope, seal


def dht_keypair():
    seed = os.urandom(32)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    # libtorrent's Ed25519 secret is the expanded, clamped SHA-512 seed.
    secret = bytearray(hashlib.sha512(seed).digest())
    secret[0] &= 248
    secret[31] &= 63
    secret[31] |= 64
    return public, bytes(secret)


def session():
    return lt.session({
        "listen_interfaces": "127.0.0.1:0",
        "outgoing_interfaces": "127.0.0.1",
        "dht_bootstrap_nodes": "",
        "enable_dht": True,
        "enable_upnp": False,
        "enable_natpmp": False,
        "enable_lsd": False,
        "dht_restrict_routing_ips": False,
        "dht_restrict_search_ips": False,
        "dht_enforce_node_id": False,
        "dht_ignore_dark_internet": False,
        "alert_mask": int(lt.alert.category_t.dht_notification | lt.alert.category_t.dht_operation_notification
                          | lt.alert.category_t.error_notification),
    })


def bootstrap(nodes):
    end = time.monotonic() + 10
    while any(not n.listen_port() for n in nodes) and time.monotonic() < end:
        time.sleep(0.1)
    ports = [n.listen_port() for n in nodes]
    assert all(ports) and len(set(ports)) == len(ports)
    for i, node in enumerate(nodes):
        for j, port in enumerate(ports):
            if i != j:
                node.add_dht_node(("127.0.0.1", port))
    time.sleep(5)


def wait_for(sessions, predicate, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        for index, ses in enumerate(sessions):
            for alert in ses.pop_alerts():
                result = predicate(index, alert)
                if result is not None:
                    return result
        time.sleep(0.1)
    raise TimeoutError("DHT operation timed out")


class EmptyMutableItem(Exception):
    """A DHT reply contains no mutable value yet."""


def verified_value(alert, public, salt, last_sequence=0):
    try:
        item = alert.item
    except RuntimeError as exc:
        # The Python binding throws when converting libtorrent's undefined entry.
        if "invalid type requested from entry" in str(exc):
            raise EmptyMutableItem() from None
        raise
    if item is None or item == {}:
        raise EmptyMutableItem()
    if not isinstance(item, dict):
        raise ValueError("invalid DHT item")
    if item["key"] != public or item["salt"] != salt:
        raise ValueError("unexpected DHT key or salt")
    if item["seq"] <= last_sequence:
        raise ValueError("stale DHT sequence")
    encoded = lt.bencode(item["value"])
    signed = (b"4:salt" + str(len(salt)).encode() + b":" + salt
              + b"3:seqi" + str(item["seq"]).encode() + b"e1:v" + encoded)
    Ed25519PublicKey.from_public_bytes(public).verify(item["signature"], signed)
    return item["value"]


def main():
    nodes = [session() for _ in range(4)]
    try:
        bootstrap(nodes)
        alice, bob = Identity.generate(), Identity.generate()
        alice_box, bob_box = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        alice_desc, bob_desc = descriptor(alice, alice_box), descriptor(bob, bob_box)
        pub, secret = dht_keypair()
        salt = b"latch-experiment-v1"
        envelope = seal(alice, bob_desc, bob.peer_id, "context from Alice")
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        assert len(encoded.encode()) < 950
        nodes[0].dht_put_mutable_item(secret, pub, encoded, salt)
        successes = wait_for(nodes, lambda i, a: a.num_success if i == 0 and isinstance(a, lt.dht_put_alert)
                             and a.num_success > 0 else None)
        nodes[1].dht_get_mutable_item(pub, salt)
        alert = wait_for(nodes, lambda i, a: a if i == 1 and isinstance(a, lt.dht_mutable_item_alert)
                         else None)
        item = verified_value(alert, pub, salt)
        sequence = alert.seq
        try:
            verified_value(alert, pub, salt, last_sequence=sequence)
        except ValueError:
            pass
        else:
            raise AssertionError("replayed DHT sequence accepted")
        recovered = json.loads(item)
        assert recovered == envelope
        assert open_envelope(recovered, alice_desc, bob, bob_box) == "context from Alice"
        ack_public, ack_secret = dht_keypair()
        ack = seal(bob, alice_desc, alice.peer_id, json.dumps({"ack": envelope["id"]}))
        nodes[1].dht_put_mutable_item(ack_secret, ack_public, json.dumps(ack, separators=(",", ":")), salt)
        wait_for(nodes, lambda i, a: a.num_success if i == 1 and isinstance(a, lt.dht_put_alert)
                 and a.num_success > 0 else None)
        nodes[0].dht_get_mutable_item(ack_public, salt)
        ack_alert = wait_for(nodes, lambda i, a: a if i == 0 and isinstance(a, lt.dht_mutable_item_alert)
                             else None)
        received_ack = json.loads(verified_value(ack_alert, ack_public, salt))
        assert json.loads(open_envelope(received_ack, bob_desc, alice, alice_box))["ack"] == envelope["id"]
        tampered = {**recovered, "recipient": alice.peer_id}
        try:
            open_envelope(tampered, alice_desc, alice, alice_box)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered envelope accepted")
        print(json.dumps({"result": "PASS", "libtorrent": lt.version, "isolated_nodes": len(nodes),
                          "dht_store_acks": successes, "sequence": sequence,
                          "envelope_bytes": len(encoded.encode()), "verified": True, "receipt": True,
                          "tamper_rejected": True, "replay_rejected": True}))
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
