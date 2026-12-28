"""Experimental paired DHT mailbox and encrypted torrent CLI. Not a production transport."""
from __future__ import annotations

import argparse
import base64
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages/python/src"))

import libtorrent as lt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from latch.identity import Identity
from latch.secure_mail import canonical, descriptor, open_envelope, seal, verify_descriptor, _private_database
from dht_smoke import EmptyMutableItem, dht_keypair, verified_value

DOMAIN = b"latch-bittorrent-offer-v1\n"
AAD = b"latch-torrent-experiment-v1"
MAIL_SALT = b"latch-mailbox-v1"
ACK_SALT = b"latch-receipt-v1"
MAX_FILE = 1024 * 1024


def require(condition, message="invalid input"):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(value)
        out.flush()
        os.fsync(out.fileno())


def atomic_json(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".latch-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(canonical(value))
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def validate_offer(offer, mode, expected):
    require(isinstance(offer, dict) and set(offer) ==
            {"v", "mode", "descriptor", "mailbox_key", "receipt_key", "signature"})
    require(type(offer["v"]) is int and offer["v"] == 1 and offer["mode"] == mode)
    verify_descriptor(offer["descriptor"], expected)
    for key in ("mailbox_key", "receipt_key"):
        require(isinstance(offer[key], str) and re.fullmatch(r"[0-9a-f]{64}", offer[key]))
    require(offer["mailbox_key"] != offer["receipt_key"])
    data = {k: v for k, v in offer.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(offer["descriptor"]["signing_key"])).verify(
            bytes.fromhex(offer["signature"]), DOMAIN + canonical(data))
    except Exception:
        raise ValueError("invalid offer signature") from None
    return offer


def initialize(root, mode):
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(root.is_dir() and not root.is_symlink() and not any(root.iterdir()), "state must be empty")
    if os.name == "posix":
        require(not root.stat().st_mode & 0o077, "state directory must be private")
    identity, box = Identity.generate(), X25519PrivateKey.generate()
    mailbox, mail_secret = dht_keypair()
    receipt, receipt_secret = dht_keypair()
    offer = {"v": 1, "mode": mode, "descriptor": descriptor(identity, box),
             "mailbox_key": mailbox.hex(), "receipt_key": receipt.hex()}
    offer["signature"] = identity.sign(DOMAIN + canonical(offer)).hex()
    private = {"mode": mode, "seed": identity.seed.hex(), "box": box.private_bytes_raw().hex(),
               "mail_secret": mail_secret.hex(), "receipt_secret": receipt_secret.hex(), "offer": offer}
    write_new(root / "private.json", canonical(private))
    write_new(root / "offer.json", canonical(offer))
    return offer


def load(root, mode, paired=True):
    private = read(root / "private.json")
    require(private["mode"] == mode, "wrong experiment version")
    identity = Identity.from_seed(bytes.fromhex(private["seed"]))
    box = X25519PrivateKey.from_private_bytes(bytes.fromhex(private["box"]))
    offer = validate_offer(private["offer"], mode, identity.peer_id)
    peer = None
    if paired:
        record = read(root / "peer.json")
        peer = validate_offer(record["offer"], mode, record["expected"])
        require(peer["descriptor"]["peer_id"] != identity.peer_id, "cannot pair with self")
    return private, identity, box, offer, peer


def journal(root):
    path = root / "journal.sqlite"
    _private_database(path)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS outbound (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL,
          envelope TEXT NOT NULL, artifact TEXT, state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS inbox (
          id TEXT PRIMARY KEY, seq INTEGER NOT NULL, ack TEXT NOT NULL);
    """)
    return db


def public_bootstrap(value):
    """Parse a numeric public IPv4 endpoint without invoking DNS."""
    try:
        host, port_text = value.rsplit(":", 1)
        address = ipaddress.IPv4Address(host)
        require(port_text.isascii() and port_text.isdecimal(), "invalid bootstrap port")
        port = int(port_text)
        require(address.is_global and not address.is_multicast and not address.is_reserved
                and 1 <= port <= 65535, "bootstrap must be a public IPv4 address and port")
        return str(address), port
    except ValueError:
        raise ValueError("bootstrap must be a public IPv4 address and port") from None


def make_session(lab_bootstrap=None, bootstrap_nodes=()):
    require(not (lab_bootstrap and bootstrap_nodes), "cannot combine bootstrap modes")
    endpoints = [public_bootstrap(node) for node in bootstrap_nodes]
    require(len(endpoints) <= 8, "at most 8 bootstrap endpoints are allowed")
    settings = {"listen_interfaces": "0.0.0.0:0", "enable_dht": True, "enable_upnp": False,
                "enable_natpmp": False, "enable_lsd": False,
                "alert_mask": int(lt.alert.category_t.dht_notification
                                  | lt.alert.category_t.dht_operation_notification
                                  | lt.alert.category_t.error_notification)}
    if endpoints:
        # Disable hostname bootstrap when explicit numeric endpoints are supplied.
        settings["dht_bootstrap_nodes"] = ""
    if lab_bootstrap:
        host, port = lab_bootstrap.rsplit(":", 1)
        require(host == "127.0.0.1" and 1 <= int(port) <= 65535, "invalid lab bootstrap")
        settings.update({"listen_interfaces": "127.0.0.1:0", "outgoing_interfaces": "127.0.0.1",
                         "dht_bootstrap_nodes": "", "dht_restrict_routing_ips": False,
                         "dht_restrict_search_ips": False, "dht_enforce_node_id": False,
                         "dht_ignore_dark_internet": False, "dht_block_ratelimit": 1000,
                         "dht_upload_rate_limit": 1000000})
    ses = lt.session(settings)
    if endpoints:
        deadline = time.monotonic() + 45
        while not ses.listen_port() and time.monotonic() < deadline:
            time.sleep(0.1)
        for endpoint in endpoints:
            ses.add_dht_node(endpoint)
        while ses.status().dht_nodes == 0 and time.monotonic() < deadline:
            time.sleep(0.2)
        require(ses.status().dht_nodes > 0, "public DHT bootstrap timed out")
        return ses
    if lab_bootstrap:
        port = int(lab_bootstrap.rsplit(":", 1)[1])
        deadline = time.monotonic() + 15
        while not ses.listen_port() and time.monotonic() < deadline:
            time.sleep(0.1)
        ses.add_dht_node(("127.0.0.1", port))
        while ses.status().dht_nodes == 0 and time.monotonic() < deadline:
            time.sleep(0.1)
        require(ses.status().dht_nodes > 0, "lab DHT bootstrap failed")
        time.sleep(1)
    else:
        deadline = time.monotonic() + 45
        while ses.status().dht_nodes == 0 and time.monotonic() < deadline:
            time.sleep(0.2)
        require(ses.status().dht_nodes > 0, "public DHT bootstrap timed out")
    return ses


def wait_alert(ses, kind, predicate=lambda a: True, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for alert in ses.pop_alerts():
            if isinstance(alert, kind) and predicate(alert):
                return alert
        time.sleep(0.1)
    raise TimeoutError("DHT operation timed out")


def iter_alerts(ses, kind, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for alert in ses.pop_alerts():
            if isinstance(alert, kind):
                yield alert
        time.sleep(0.1)


def put(ses, private, offer, field, salt, envelope):
    wire = canonical(envelope).decode("ascii")
    require(len(lt.bencode(wire)) <= 1000, "DHT envelope exceeds 1000 bytes")
    key = bytes.fromhex(offer[field + "_key"])
    secret = bytes.fromhex(private[field.replace("mailbox", "mail") + "_secret"])
    ses.dht_put_mutable_item(secret, key, wire, salt)
    # Each session has only one outstanding mutable operation. libtorrent's
    # alert.salt binding can be text even when the item salt is bytes.
    alert = wait_alert(ses, lt.dht_put_alert, lambda a: a.num_success > 0)
    return alert.num_success


def get(ses, public, salt, lab=False, timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        ses.dht_get_mutable_item(public, salt)
        for alert in iter_alerts(ses, lt.dht_mutable_item_alert, min(15, end - time.monotonic())):
            try:
                value = verified_value(alert, public, salt)
            except EmptyMutableItem:
                continue
            except ValueError as exc:
                # Alerts from an earlier lookup can arrive after the next one starts.
                if str(exc) == "unexpected DHT key or salt":
                    continue
                raise
            return json.loads(value), alert.seq
    raise TimeoutError("DHT item unavailable")


def make_artifact(root, data):
    require(0 < len(data) <= MAX_FILE, "file must be 1 byte to 1 MiB")
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, data, AAD)
    name = str(uuid.uuid4())
    directory = root / "artifacts" / name
    directory.mkdir(parents=True, mode=0o700)
    write_new(directory / "payload.bin", encrypted)
    files = lt.file_storage()
    files.add_file("payload.bin", len(encrypted))
    torrent = lt.create_torrent(files, 16384, lt.create_torrent.v1_only)
    lt.set_piece_hashes(torrent, str(directory))
    metadata = lt.bencode(torrent.generate())
    write_new(directory / "payload.torrent", metadata)
    info = lt.torrent_info(lt.bdecode(metadata))
    manifest = {"infohash": str(info.info_hashes().v1), "size": len(encrypted),
                "sha256": hashlib.sha256(encrypted).hexdigest(),
                "key": base64.b64encode(key).decode(), "nonce": base64.b64encode(nonce).decode()}
    return name, manifest


def validate_manifest(m):
    require(isinstance(m, dict) and set(m) == {"infohash", "size", "sha256", "key", "nonce"})
    require(isinstance(m["infohash"], str) and re.fullmatch(r"[0-9a-f]{40}", m["infohash"]))
    require(isinstance(m["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", m["sha256"]))
    require(type(m["size"]) is int and 16 <= m["size"] <= MAX_FILE + 16)
    require(isinstance(m["key"], str) and isinstance(m["nonce"], str))
    key, nonce = base64.b64decode(m["key"], validate=True), base64.b64decode(m["nonce"], validate=True)
    require(len(key) == 32 and len(nonce) == 12)
    return key, nonce


def add_torrent(ses, params, lab):
    params.flags &= ~lt.torrent_flags.paused
    params.flags &= ~lt.torrent_flags.auto_managed
    params.flags |= (lt.torrent_flags.disable_pex | lt.torrent_flags.disable_lsd
                     | lt.torrent_flags.override_trackers | lt.torrent_flags.override_web_seeds)
    params.trackers = []
    return ses.add_torrent(params)


def download_artifact(ses, manifest, output, lab):
    key, nonce = validate_manifest(manifest)
    require(not output.exists(), "output already exists")
    infohash = lt.sha1_hash(bytes.fromhex(manifest["infohash"]))
    peers = []
    deadline = time.monotonic() + 90
    while not peers and time.monotonic() < deadline:
        ses.dht_get_peers(infohash)
        try:
            alert = wait_alert(ses, lt.dht_get_peers_reply_alert, lambda a: a.num_peers() > 0, seconds=15)
            for host, port in alert.peers():
                try:
                    ip = ipaddress.ip_address(host)
                    if (ip.is_global or (lab and ip.is_loopback)) and 1 <= port <= 65535:
                        peers.append((host, port))
                except ValueError:
                    pass
        except TimeoutError:
            pass
        if not peers:
            time.sleep(2)
    require(peers, "no permitted seed endpoints")
    with tempfile.TemporaryDirectory() as tmp:
        params = lt.parse_magnet_uri("magnet:?xt=urn:btih:" + manifest["infohash"])
        params.save_path = tmp
        params.flags |= lt.torrent_flags.upload_mode | lt.torrent_flags.disable_dht
        handle = add_torrent(ses, params, lab)
        try:
            deadline = time.monotonic() + 90
            def wait_for_transfer(predicate):
                next_connect = 0
                while time.monotonic() < deadline:
                    if predicate():
                        return True
                    if time.monotonic() >= next_connect:
                        for endpoint in peers[:8]:
                            handle.connect_peer(endpoint)
                        next_connect = time.monotonic() + 5
                    time.sleep(0.2)
                return False
            wait_for_transfer(lambda: handle.status().has_metadata)
            require(handle.status().has_metadata, "torrent metadata unavailable")
            info = handle.torrent_file()
            files = info.files()
            require(str(info.info_hashes().v1) == manifest["infohash"] and files.num_files() == 1
                    and files.file_path(0) == "payload.bin" and files.file_size(0) == manifest["size"],
                    "unexpected torrent metadata")
            handle.unset_flags(lt.torrent_flags.upload_mode)
            wait_for_transfer(lambda: handle.status().is_seeding)
            require(handle.status().is_seeding, "torrent download timed out")
            encrypted = (Path(tmp) / "payload.bin").read_bytes()
            require(hashlib.sha256(encrypted).hexdigest() == manifest["sha256"], "ciphertext digest mismatch")
            plaintext = AESGCM(key).decrypt(nonce, encrypted, AAD)
            write_new(output, plaintext)
        finally:
            ses.remove_torrent(handle)


def seed_artifact(root, db, ses, seconds):
    row = db.execute("SELECT artifact,state FROM outbound WHERE singleton=1").fetchone()
    require(row and row["artifact"] and row["state"] == "pending", "no pending torrent")
    directory = root / "artifacts" / str(uuid.UUID(row["artifact"]))
    params = lt.add_torrent_params()
    params.ti = lt.torrent_info(str(directory / "payload.torrent"))
    params.save_path = str(directory)
    handle = add_torrent(ses, params, False)
    try:
        ready = time.monotonic() + 30
        while not handle.status().is_seeding and time.monotonic() < ready:
            time.sleep(0.2)
        require(handle.status().is_seeding, "local torrent is not ready")
        deadline = time.monotonic() + seconds
        print(json.dumps({"status": "seeding", "seconds": seconds}), flush=True)
        while time.monotonic() < deadline:
            if handle.status().is_seeding:
                ses.dht_announce(params.ti.info_hashes().v1, ses.listen_port(), 0)
            time.sleep(min(10, max(0, deadline - time.monotonic())))
    finally:
        ses.remove_torrent(handle)


def publish_pending(root, private, offer, ses):
    with closing(journal(root)) as db:
        row = db.execute("SELECT * FROM outbound WHERE singleton=1").fetchone()
        require(row and row["state"] == "pending", "no pending message")
        envelope = json.loads(row["envelope"])
    copies = put(ses, private, offer, "mailbox", MAIL_SALT, envelope)
    return {"status": "published", "id": envelope["id"], "dht_store_acks": copies}


def send(root, mode, private, identity, peer, args, ses):
    target = peer["descriptor"]
    with closing(journal(root)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT state FROM outbound WHERE singleton=1").fetchone()
        require(not old or old["state"] == "delivered", "pending delivery exists; use retry or check")
        artifact = None
        if mode == "dht":
            require(args.file is None, "DHT mode reads text from stdin")
            text = sys.stdin.read(4097)
            require(0 < len(text.encode()) <= 2000, "invalid message size")
            body = {"v": 1, "mode": mode, "kind": "message", "text": text}
        else:
            require(args.file is not None, "torrent mode requires --file")
            path = Path(args.file)
            require(path.is_file() and 0 < path.stat().st_size <= MAX_FILE, "file must be 1 byte to 1 MiB")
            artifact, manifest = make_artifact(root, path.read_bytes())
            body = {"v": 1, "mode": mode, "kind": "torrent", "manifest": manifest}
        envelope = seal(identity, target, target["peer_id"], canonical(body).decode("ascii"))
        require(len(lt.bencode(canonical(envelope).decode("ascii"))) <= 1000, "message too large for DHT")
        db.execute("INSERT OR REPLACE INTO outbound VALUES(1,?,?,?,'pending')",
                   (envelope["id"], canonical(envelope).decode(), artifact))
    return publish_pending(root, private, private["offer"], ses)


def receive(root, mode, private, identity, box, peer, args, ses, lab):
    public = bytes.fromhex(peer["mailbox_key"])
    envelope, seq = get(ses, public, MAIL_SALT, lab)
    body = json.loads(open_envelope(envelope, peer["descriptor"], identity, box))
    require(isinstance(body, dict) and body.get("v") == 1 and body.get("mode") == mode)
    with closing(journal(root)) as db:
        old = db.execute("SELECT * FROM inbox WHERE id=?", (envelope["id"],)).fetchone()
        latest = db.execute("SELECT COALESCE(MAX(seq),0) FROM inbox").fetchone()[0]
        require(seq >= latest, "stale DHT sequence")
        if old:
            ack = json.loads(old["ack"])
            with db:
                db.execute("UPDATE inbox SET seq=MAX(seq,?) WHERE id=?", (seq, envelope["id"]))
            result = {"status": "duplicate", "id": envelope["id"]}
        else:
            require(seq > latest, "conflicting DHT sequence")
            if mode == "dht":
                require(set(body) == {"v", "mode", "kind", "text"} and body["kind"] == "message"
                        and isinstance(body["text"], str) and 0 < len(body["text"].encode()) <= 2000)
                result = {"status": "received", "id": envelope["id"], "text": body["text"]}
            else:
                require(set(body) == {"v", "mode", "kind", "manifest"} and body["kind"] == "torrent")
                require(args.output is not None, "torrent receive requires --output")
                download_artifact(ses, body["manifest"], Path(args.output), lab)
                result = {"status": "received", "id": envelope["id"], "output": str(args.output)}
            ack = seal(identity, peer["descriptor"], peer["descriptor"]["peer_id"],
                       canonical({"v": 1, "mode": mode, "kind": "ack", "id": envelope["id"]}).decode())
            with db:
                db.execute("INSERT INTO inbox VALUES(?,?,?)", (envelope["id"], seq, canonical(ack).decode()))
    try:
        put(ses, private, private["offer"], "receipt", ACK_SALT, ack)
        result["receipt"] = "published"
    except TimeoutError:
        result["receipt"] = "pending; run receive again to republish"
    return result


def check(root, mode, identity, box, peer, ses, lab):
    with closing(journal(root)) as db:
        row = db.execute("SELECT * FROM outbound WHERE singleton=1").fetchone()
        require(row is not None, "no outgoing message")
        if row["state"] == "delivered":
            return {"status": "delivered", "id": row["id"]}
        envelope, _ = get(ses, bytes.fromhex(peer["receipt_key"]), ACK_SALT, lab)
        ack = json.loads(open_envelope(envelope, peer["descriptor"], identity, box))
        require(ack == {"v": 1, "mode": mode, "kind": "ack", "id": row["id"]}, "unexpected receipt")
        with db:
            db.execute("UPDATE outbound SET state='delivered' WHERE singleton=1 AND id=?", (row["id"],))
        return {"status": "delivered", "id": row["id"]}


def main(mode):
    parser = argparse.ArgumentParser(description="Experimental Latch " + mode + " peer")
    parser.add_argument("--state", required=True, type=Path, help="Private state directory")
    parser.add_argument("--bootstrap", action="append", default=[], metavar="IP:PORT",
                        help="Public IPv4 DHT bootstrap endpoint; repeat up to 8 times to bypass DNS")
    parser.add_argument("--lab-bootstrap", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "offer", "status", "retry", "check"):
        sub.add_parser(name)
    p = sub.add_parser("pair")
    p.add_argument("--offer", required=True, type=Path)
    p.add_argument("--expected-peer-id", required=True)
    p = sub.add_parser("send")
    p.add_argument("--file", type=Path)
    p = sub.add_parser("receive")
    p.add_argument("--output", type=Path)
    if mode == "torrent":
        p = sub.add_parser("seed")
        p.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()
    root = args.state.absolute()
    try:
        if args.command == "init":
            offer = initialize(root, mode)
            result = {"peer_id": offer["descriptor"]["peer_id"], "offer_file": str(root / "offer.json")}
        else:
            require(root.is_dir() and not root.is_symlink(), "invalid state directory")
            if os.name == "posix":
                require(not root.stat().st_mode & 0o077, "state directory must be private")
            if args.command in ("offer", "pair"):
                private, identity, box, offer, _ = load(root, mode, paired=False)
                if args.command == "offer":
                    result = offer
                else:
                    other = validate_offer(read(args.offer), mode, args.expected_peer_id)
                    require(other["descriptor"]["peer_id"] != identity.peer_id, "cannot pair with self")
                    write_new(root / "peer.json", canonical({"offer": other, "expected": args.expected_peer_id}))
                    result = {"status": "paired", "peer_id": args.expected_peer_id}
            else:
                private, identity, box, offer, peer = load(root, mode)
                if args.command == "status":
                    with closing(journal(root)) as db:
                        row = db.execute("SELECT id,state FROM outbound WHERE singleton=1").fetchone()
                        result = {"outbound": dict(row) if row else None,
                                  "received": db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]}
                else:
                    ses = make_session(args.lab_bootstrap, args.bootstrap)
                    if args.command == "send":
                        result = send(root, mode, private, identity, peer, args, ses)
                    elif args.command == "retry":
                        result = publish_pending(root, private, offer, ses)
                    elif args.command == "receive":
                        result = receive(root, mode, private, identity, box, peer, args, ses, bool(args.lab_bootstrap))
                    elif args.command == "check":
                        result = check(root, mode, identity, box, peer, ses, bool(args.lab_bootstrap))
                    elif args.command == "seed":
                        require(60 <= args.seconds <= 3600, "seed duration must be 60 to 3600 seconds")
                        with closing(journal(root)) as db:
                            seed_artifact(root, db, ses, args.seconds)
                        result = {"status": "seed stopped"}
                    else:
                        raise ValueError("unknown command")
        print(json.dumps(result, ensure_ascii=True), flush=True)
    except (OSError, ValueError, RuntimeError, TimeoutError, sqlite3.Error, KeyError, TypeError,
            InvalidSignature, InvalidTag) as exc:
        detail = "cryptographic verification failed" if isinstance(exc, (InvalidSignature, InvalidTag)) else str(exc)
        print(json.dumps({"error": type(exc).__name__, "detail": detail}), file=sys.stderr)
        raise SystemExit(1) from None
