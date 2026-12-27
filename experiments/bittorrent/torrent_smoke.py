"""Transfer a large encrypted context via a real torrent announced through BEP 44."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time

import libtorrent as lt
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from latch.identity import Identity
from latch.secure_mail import descriptor, open_envelope, seal
from dht_smoke import bootstrap, dht_keypair, session, verified_value, wait_for


def wait_until(predicate, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise TimeoutError("torrent transfer timed out")


def wait_for_peer(handle, predicate, endpoint, timeout=60):
    deadline, next_connect = time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        if predicate():
            return
        if time.monotonic() >= next_connect:
            handle.connect_peer(endpoint)
            next_connect = time.monotonic() + 3
        time.sleep(0.2)
    raise TimeoutError("torrent peer connection timed out")


def validate_manifest(value):
    if (not isinstance(value, dict) or set(value) != {"v", "infohash", "size", "sha256", "key", "nonce"}
            or type(value["v"]) is not int or value["v"] != 1
            or not isinstance(value["infohash"], str) or not re.fullmatch(r"[0-9a-f]{40}", value["infohash"])
            or not isinstance(value["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])
            or type(value["size"]) is not int or not 16 <= value["size"] <= 1024 * 1024):
        raise ValueError("invalid torrent manifest")
    if not isinstance(value["key"], str) or not isinstance(value["nonce"], str):
        raise ValueError("invalid encryption parameters")
    if len(base64.b64decode(value["key"], validate=True)) != 32 or len(
            base64.b64decode(value["nonce"], validate=True)) != 12:
        raise ValueError("invalid encryption parameters")
    return value


def main():
    nodes = [session() for _ in range(4)]
    try:
        bootstrap(nodes)
        alice, bob = Identity.generate(), Identity.generate()
        a_box, b_box = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        a_desc, b_desc = descriptor(alice, a_box), descriptor(bob, b_box)
        plaintext = os.urandom(128 * 1024)
        key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"latch-torrent-experiment-v1")
        with tempfile.TemporaryDirectory() as tmp:
            seed_dir, receive_dir = Path(tmp) / "seed", Path(tmp) / "receive"
            seed_dir.mkdir()
            receive_dir.mkdir()
            (seed_dir / "payload.bin").write_bytes(ciphertext)
            files = lt.file_storage()
            files.add_file("payload.bin", len(ciphertext))
            torrent = lt.create_torrent(files, 16384, lt.create_torrent.v1_only)
            torrent.set_priv(False)
            lt.set_piece_hashes(torrent, str(seed_dir))
            info = lt.torrent_info(torrent.generate())
            infohash = str(info.info_hashes().v1)
            params = lt.add_torrent_params()
            params.ti, params.save_path = info, str(seed_dir)
            params.flags &= ~lt.torrent_flags.paused
            params.flags &= ~lt.torrent_flags.auto_managed
            seed = nodes[0].add_torrent(params)
            wait_until(lambda: seed.status().is_seeding)

            public, secret = dht_keypair()
            salt = b"latch-torrent-experiment-v1"
            pointer = {"v": 1, "infohash": infohash, "size": len(ciphertext),
                       "sha256": hashlib.sha256(ciphertext).hexdigest(),
                       "key": base64.b64encode(key).decode(), "nonce": base64.b64encode(nonce).decode()}
            envelope = seal(alice, b_desc, bob.peer_id, json.dumps(pointer, separators=(",", ":")))
            wire = json.dumps(envelope, separators=(",", ":"))
            assert len(wire.encode()) < 1000
            nodes[0].dht_put_mutable_item(secret, public, wire, salt)
            wait_for(nodes, lambda i, a: a.num_success if i == 0 and isinstance(a, lt.dht_put_alert)
                     and a.num_success > 0 else None)
            nodes[1].dht_get_mutable_item(public, salt)
            alert = wait_for(nodes, lambda i, a: a if i == 1 and isinstance(a, lt.dht_mutable_item_alert)
                             else None)
            received = json.loads(verified_value(alert, public, salt))
            manifest = validate_manifest(json.loads(open_envelope(received, a_desc, bob, b_box)))
            assert manifest == pointer

            # Discover the seed using the isolated DHT. No tracker is configured.
            info_hash = lt.sha1_hash(bytes.fromhex(manifest["infohash"]))
            nodes[0].dht_announce(info_hash, nodes[0].listen_port(), 0)
            time.sleep(2)
            nodes[1].dht_get_peers(info_hash)
            peers = wait_for(nodes, lambda i, a: a.peers() if i == 1
                             and isinstance(a, lt.dht_get_peers_reply_alert) and a.num_peers() > 0 else None)
            endpoint = next((p for p in peers if p[0] == "127.0.0.1" and p[1] == nodes[0].listen_port()), None)
            assert endpoint is not None
            params = lt.parse_magnet_uri("magnet:?xt=urn:btih:" + manifest["infohash"])
            params.save_path = str(receive_dir)
            params.flags &= ~lt.torrent_flags.paused
            params.flags &= ~lt.torrent_flags.auto_managed
            params.flags |= lt.torrent_flags.upload_mode
            download = nodes[1].add_torrent(params)
            wait_for_peer(download, lambda: download.status().has_metadata, endpoint)
            received_info = download.torrent_file()
            storage = received_info.files()
            if (str(received_info.info_hashes().v1) != manifest["infohash"]
                    or storage.num_files() != 1 or storage.file_path(0) != "payload.bin"
                    or storage.file_size(0) != manifest["size"]):
                raise ValueError("unexpected torrent metadata")
            download.unset_flags(lt.torrent_flags.upload_mode)
            wait_for_peer(download, lambda: download.status().is_seeding, endpoint)
            result = (receive_dir / "payload.bin").read_bytes()
            if hashlib.sha256(result).hexdigest() != manifest["sha256"]:
                raise ValueError("ciphertext digest mismatch")
            decrypted = AESGCM(base64.b64decode(manifest["key"], validate=True)).decrypt(
                base64.b64decode(manifest["nonce"], validate=True), result, b"latch-torrent-experiment-v1")
            assert decrypted == plaintext
            print(json.dumps({"result": "PASS", "transport": "BEP44 + BitTorrent",
                              "plaintext_bytes": len(plaintext), "encrypted_bytes": len(ciphertext),
                              "pointer_bytes": len(wire.encode()), "verified": True,
                              "peer_discovery": "isolated DHT"}))
            nodes[1].remove_torrent(download)
            nodes[0].remove_torrent(seed)
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
