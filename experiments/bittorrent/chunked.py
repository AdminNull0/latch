"""Experimental encrypted context over immutable BEP 44 items."""
import argparse
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import uuid

import libtorrent as lt
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from peer import (atomic_json, initialize, iter_alerts, journal, load,
                  make_session, put, read, require, validate_offer, write_new)
from latch.secure_mail import canonical, open_envelope, seal

MODE = "chunks"
MAX_BYTES = 64 * 1024
CHUNK_BYTES = 700
FANOUT = 20
WRITE_WINDOW = 1
READ_WINDOW = 4
AAD = b"latch-dht-chunked-context-v1"


def slots(db):
    db.execute("""CREATE TABLE IF NOT EXISTS chunk_slots (
        direction TEXT NOT NULL, generation INTEGER NOT NULL, id TEXT NOT NULL,
        PRIMARY KEY(direction,generation), UNIQUE(direction,id))""")


def slot_salt(direction, generation):
    require(direction in ("mail", "ack") and type(generation) is int and 0 < generation < 10**12)
    return f"latch-chunks-{direction}-v2:{generation}".encode("ascii")


def outgoing_slot(root, message_id, create=False):
    with closing(journal(root)) as db:
        slots(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT generation FROM chunk_slots WHERE direction='out' AND id=?",
                             (message_id,)).fetchone()
            if row:
                return row[0]
            require(create, "pending legacy message must be migrated with retry")
            generation = db.execute("SELECT COALESCE(MAX(generation),0)+1 FROM chunk_slots WHERE direction='out'").fetchone()[0]
            db.execute("INSERT INTO chunk_slots VALUES('out',?,?)", (generation, message_id))
            return generation


def incoming_slot(root):
    with closing(journal(root)) as db:
        slots(db)
        return db.execute("SELECT COALESCE(MAX(generation),0) FROM chunk_slots WHERE direction='in'").fetchone()[0]


def digest(value):
    return hashlib.sha1(lt.bencode(value)).hexdigest()


def bundle(data):
    require(0 < len(data) <= MAX_BYTES, "file must be 1 byte to 64 KiB")
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, AAD)
    items = {}

    def add(value):
        target = digest(value)
        items[target] = value
        return target

    leaves = [add("c:" + base64.b64encode(ciphertext[i:i + CHUNK_BYTES]).decode())
              for i in range(0, len(ciphertext), CHUNK_BYTES)]
    indexes = [add("i:" + "".join(leaves[i:i + FANOUT])) for i in range(0, len(leaves), FANOUT)]
    root = add("i:" + "".join(indexes))
    manifest = {"v": 1, "root": root, "size": len(ciphertext),
                "sha256": hashlib.sha256(ciphertext).hexdigest(),
                "key": base64.b64encode(key).decode(), "nonce": base64.b64encode(nonce).decode()}
    return manifest, items


def validate_manifest(m):
    require(isinstance(m, dict) and set(m) == {"v", "root", "size", "sha256", "key", "nonce"})
    require(type(m["v"]) is int and m["v"] == 1)
    require(isinstance(m["root"], str) and re.fullmatch(r"[0-9a-f]{40}", m["root"]))
    require(isinstance(m["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", m["sha256"]))
    require(type(m["size"]) is int and 17 <= m["size"] <= MAX_BYTES + 16)
    require(isinstance(m["key"], str) and isinstance(m["nonce"], str))
    key, nonce = base64.b64decode(m["key"], validate=True), base64.b64decode(m["nonce"], validate=True)
    require(len(key) == 32 and len(nonce) == 12)
    return key, nonce


def publish_items(ses, items, lab=False, checkpoint=None):
    saved = read(checkpoint) if checkpoint and checkpoint.exists() else {}
    require(isinstance(saved, dict), "invalid publication checkpoint")
    now = time.time()
    saved = {key: stamp for key, stamp in saved.items() if key in items and type(stamp) in (int, float)
             and 0 <= now - stamp < 900}
    entries = [(key, value) for key, value in items.items() if key not in saved]
    for start in range(0, len(entries), WRITE_WINDOW):
        pending = dict(entries[start:start + WRITE_WINDOW])
        for attempt in range(3):
            if not pending:
                break
            for target, value in pending.items():
                require(digest(value) == target and len(lt.bencode(value)) <= 1000, "invalid local item")
                require(str(ses.dht_put_immutable_item(value)) == target, "unexpected item hash")
            for alert in iter_alerts(ses, lt.dht_put_alert, 30):
                target = str(alert.target)
                if target in pending:
                    if alert.num_success > 0:
                        del pending[target]
                        saved[target] = time.time()
                        if checkpoint:
                            atomic_json(checkpoint, saved)
                    break
            if pending:
                time.sleep(0.1 if lab else 5 * (attempt + 1))
        require(not pending, f"DHT chunk publication incomplete ({len(saved)}/{len(items)}); run retry")
        # Bound traffic to public nodes. The private lab uses an isolated DHT.
        if not lab:
            time.sleep(2.5)


def fetch_items(ses, targets, *, timeout=20, attempts=3):
    result = {}
    unique = list(dict.fromkeys(targets))
    for start in range(0, len(unique), READ_WINDOW):
        pending = set(unique[start:start + READ_WINDOW])
        for _ in range(attempts):
            if not pending:
                break
            for target in pending:
                ses.dht_get_immutable_item(lt.sha1_hash(bytes.fromhex(target)))
            for alert in iter_alerts(ses, lt.dht_immutable_item_alert, timeout):
                target = str(alert.target)
                if target not in pending:
                    continue
                try:
                    item = alert.item
                except RuntimeError as exc:
                    if "invalid type requested from entry" in str(exc):
                        continue
                    raise
                if not item or "value" not in item:
                    continue
                value = item["value"]
                require(isinstance(value, bytes) and len(value) <= 1000 and digest(value) == target,
                        "immutable item hash mismatch")
                result[target] = value.decode("ascii")
                pending.remove(target)
                if not pending:
                    break
        require(not pending, "DHT chunks unavailable")
    return result


def index_hashes(value):
    require(isinstance(value, str) and value.startswith("i:"))
    raw = value[2:]
    require(0 < len(raw) <= FANOUT * 40 and len(raw) % 40 == 0 and re.fullmatch(r"[0-9a-f]+", raw))
    return [raw[i:i + 40] for i in range(0, len(raw), 40)]


def recover(ses, manifest):
    validate_manifest(manifest)
    root = manifest["root"]
    groups = index_hashes(fetch_items(ses, [root])[root])
    expected = (manifest["size"] + CHUNK_BYTES - 1) // CHUNK_BYTES
    require(len(groups) == (expected + FANOUT - 1) // FANOUT, "invalid index size")
    indexes = fetch_items(ses, groups)
    leaves = [h for group in groups for h in index_hashes(indexes[group])]
    require(len(leaves) == expected, "invalid chunk count")
    chunks = fetch_items(ses, leaves)
    return decrypt_chunks(manifest, leaves, chunks)


def decrypt_chunks(manifest, leaves, chunks):
    key, nonce = validate_manifest(manifest)
    data = bytearray()
    for leaf in leaves:
        value = chunks[leaf]
        require(value.startswith("c:"))
        chunk = base64.b64decode(value[2:], validate=True)
        require(0 < len(chunk) <= CHUNK_BYTES)
        data.extend(chunk)
    require(len(data) == manifest["size"] and hashlib.sha256(data).hexdigest() == manifest["sha256"],
            "ciphertext digest mismatch")
    return AESGCM(key).decrypt(nonce, bytes(data), AAD)


def queue(root, identity, peer, path):
    require(path.is_file() and 0 < path.stat().st_size <= MAX_BYTES, "file must be 1 byte to 64 KiB")
    manifest, items = bundle(path.read_bytes())
    target = peer["descriptor"]
    envelope = seal(identity, target, target["peer_id"], canonical({"v": 1, "mode": MODE,
                    "kind": "chunks", "manifest": manifest}).decode())
    require(len(lt.bencode(canonical(envelope).decode())) <= 1000, "manifest exceeds DHT limit")
    with closing(journal(root)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT state FROM outbound WHERE singleton=1").fetchone()
        require(not old or old["state"] == "delivered", "pending delivery exists; use retry or check")
        artifact = str(uuid.uuid4())
        directory = root / "chunks" / artifact
        directory.mkdir(parents=True, mode=0o700)
        write_new(directory / "items.json", canonical(items))
        db.execute("INSERT OR REPLACE INTO outbound VALUES(1,?,?,?,'pending')",
                   (envelope["id"], canonical(envelope).decode(), artifact))


def publish(root, private, offer, ses, lab=False):
    with closing(journal(root)) as db:
        row = db.execute("SELECT * FROM outbound WHERE singleton=1").fetchone()
        require(row and row["state"] == "pending", "no pending message")
        directory = root / "chunks" / str(uuid.UUID(row["artifact"]))
        items = read(directory / "items.json")
        envelope = json.loads(row["envelope"])
    generation = outgoing_slot(root, envelope["id"], create=True)
    publish_items(ses, items, lab, directory / "published.json")
    copies = put(ses, private, offer, "mailbox", slot_salt("mail", generation), envelope)
    return {"status": "published", "id": envelope["id"], "generation": generation,
            "items": len(items), "dht_store_acks": copies}


def refresh_checkpoint(root, ses):
    """Check pending immutable items before reusing an old checkpoint."""
    with closing(journal(root)) as db:
        row = db.execute("SELECT artifact,state FROM outbound WHERE singleton=1").fetchone()
        require(row and row["state"] == "pending", "no pending message")
        directory = root / "chunks" / str(uuid.UUID(row["artifact"]))
        items = read(directory / "items.json")
    found = fetch_items(ses, list(items))
    require(found == items, "DHT items differ from the pending bundle")
    atomic_json(directory / "published.json", {key: time.time() for key in items})
    return {"status": "verified", "items": len(items)}


def receive(root, private, identity, box, peer, ses, output, wait_seconds=None):
    from peer import get
    last = incoming_slot(root)
    generation = last + 1
    key = bytes.fromhex(peer["mailbox_key"])
    try:
        envelope, seq = get(ses, key, slot_salt("mail", generation),
                            timeout=wait_seconds if wait_seconds is not None else (20 if last else 90))
    except TimeoutError:
        if not last or wait_seconds is not None:
            raise
        generation = last
        envelope, seq = get(ses, key, slot_salt("mail", generation))
    body = json.loads(open_envelope(envelope, peer["descriptor"], identity, box))
    require(isinstance(body, dict) and set(body) == {"v", "mode", "kind", "manifest"}
            and body["v"] == 1 and body["mode"] == MODE and body["kind"] == "chunks")
    with closing(journal(root)) as db:
        old = db.execute("SELECT * FROM inbox WHERE id=?", (envelope["id"],)).fetchone()
        slots(db)
        if old:
            ack = json.loads(old["ack"])
            require(generation == last, "message reused in another slot")
            result = {"status": "duplicate", "id": envelope["id"]}
        else:
            require(generation == last + 1, "unexpected message slot")
            require(not output.exists(), "output already exists")
            plaintext = recover(ses, body["manifest"])
            write_new(output, plaintext)
            ack = seal(identity, peer["descriptor"], peer["descriptor"]["peer_id"],
                       canonical({"v": 1, "mode": MODE, "kind": "ack", "id": envelope["id"]}).decode())
            with db:
                db.execute("INSERT INTO inbox VALUES(?,?,?)", (envelope["id"], seq, canonical(ack).decode()))
                db.execute("INSERT INTO chunk_slots VALUES('in',?,?)", (generation, envelope["id"]))
            result = {"status": "received", "id": envelope["id"], "output": str(output)}
    try:
        put(ses, private, private["offer"], "receipt", slot_salt("ack", generation), ack)
        result["receipt"] = "published"
    except TimeoutError:
        result["receipt"] = "pending; run receive again to republish"
    return result


def check_delivery(root, identity, box, peer, ses, wait_seconds=90):
    from peer import get
    with closing(journal(root)) as db:
        row = db.execute("SELECT id,state FROM outbound WHERE singleton=1").fetchone()
        require(row is not None, "no outgoing message")
        if row["state"] == "delivered":
            return {"status": "delivered", "id": row["id"]}
    generation = outgoing_slot(root, row["id"])
    envelope, _ = get(ses, bytes.fromhex(peer["receipt_key"]), slot_salt("ack", generation), timeout=wait_seconds)
    ack = json.loads(open_envelope(envelope, peer["descriptor"], identity, box))
    require(ack == {"v": 1, "mode": MODE, "kind": "ack", "id": row["id"]}, "unexpected receipt")
    with closing(journal(root)) as db, db:
        db.execute("UPDATE outbound SET state='delivered' WHERE singleton=1 AND id=?", (row["id"],))
    return {"status": "delivered", "id": row["id"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--bootstrap", action="append", default=[], metavar="IP:PORT")
    parser.add_argument("--lab-bootstrap", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "offer", "status", "retry", "refresh", "check"):
        sub.add_parser(name)
    p = sub.add_parser("pair")
    p.add_argument("--offer", type=Path, required=True)
    p.add_argument("--expected-peer-id", required=True)
    p = sub.add_parser("send")
    p.add_argument("--file", type=Path, required=True)
    p = sub.add_parser("receive")
    p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.state.absolute()
    try:
        if args.command == "init":
            offer = initialize(root, MODE)
            result = {"peer_id": offer["descriptor"]["peer_id"], "offer_file": str(root / "offer.json")}
        else:
            require(root.is_dir() and not root.is_symlink(), "invalid state directory")
            if os.name == "posix":
                require(not root.stat().st_mode & 0o077, "state directory must be private")
            private, identity, box, offer, peer = load(root, MODE, paired=args.command not in ("offer", "pair"))
            if args.command == "offer":
                result = offer
            elif args.command == "pair":
                other = validate_offer(read(args.offer), MODE, args.expected_peer_id)
                require(other["descriptor"]["peer_id"] != identity.peer_id, "cannot pair with self")
                write_new(root / "peer.json", canonical({"offer": other, "expected": args.expected_peer_id}))
                result = {"status": "paired", "peer_id": args.expected_peer_id}
            elif args.command == "status":
                with closing(journal(root)) as db:
                    row = db.execute("SELECT id,state FROM outbound WHERE singleton=1").fetchone()
                    result = {"outbound": dict(row) if row else None,
                              "received": db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]}
            else:
                ses = make_session(args.lab_bootstrap, args.bootstrap)
                if args.command == "send":
                    queue(root, identity, peer, args.file)
                    result = publish(root, private, offer, ses, bool(args.lab_bootstrap))
                elif args.command == "retry":
                    result = publish(root, private, offer, ses, bool(args.lab_bootstrap))
                elif args.command == "refresh":
                    result = refresh_checkpoint(root, ses)
                elif args.command == "receive":
                    result = receive(root, private, identity, box, peer, ses, args.output)
                else:
                    result = check_delivery(root, identity, box, peer, ses)
        print(json.dumps(result), flush=True)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError, InvalidSignature, InvalidTag) as exc:
        detail = "cryptographic verification failed" if isinstance(exc, (InvalidSignature, InvalidTag)) else str(exc)
        print(json.dumps({"error": type(exc).__name__, "detail": detail}), file=sys.stderr)
        raise SystemExit(1) from None
