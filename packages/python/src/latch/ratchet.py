"""Opt-in, persistent two-peer Olm sessions. Requires the ratchet extra."""
from contextlib import closing, contextmanager
import base64
import json
import os
from pathlib import Path
import sqlite3
import stat
import ssl
import time
import urllib.error
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .secure_mail import (_new_file, _private_database, _signed, _verify, canonical,
                          open_envelope, seal, verify_descriptor)

DOMAIN = b"latch-olm-offer-v1"
FORMAT = "latch.olm.v1"
ACK = "latch.olm.ack.v1"
MAX_RECORDS = 10000


def _olm():
    try:
        import vodozemac
    except ImportError as exc:
        raise RuntimeError("install latch-sdk[ratchet] to use Olm") from exc
    return vodozemac


def _uuid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or uuid.UUID(value).version != 4:
        raise ValueError("invalid ratchet id")
    return value


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _decode(value):
    raw = base64.b64decode(value, validate=True)
    if _b64(raw) != value:
        raise ValueError("invalid base64")
    return raw


class RatchetStore:
    """One pinned peer per store. State changes and wire queues commit together."""

    def __init__(self, root, identity, box, peer):
        self.root = Path(root)
        self.identity, self.box = identity, box
        self.peer = verify_descriptor(peer, peer["peer_id"])
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            info = self.root.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("insecure ratchet state directory")
        key_path = self.root / "ratchet-key.json"
        self.path = self.root / "ratchet.sqlite"
        if self.root.is_symlink() or self.path.is_symlink() or (self.path.exists() and not key_path.exists()):
            raise ValueError("ratchet state or storage key unavailable")
        try:
            _new_file(key_path, {"key": os.urandom(32).hex()}, private=True)
        except FileExistsError:
            pass
        if key_path.is_symlink() or not key_path.is_file() or (os.name == "posix" and
                (key_path.stat().st_uid != os.getuid() or key_path.stat().st_mode & 0o077)):
            raise ValueError("insecure ratchet key file")
        master = bytes.fromhex(json.loads(key_path.read_text(encoding="utf-8"))["key"])
        if len(master) != 32:
            raise ValueError("invalid ratchet storage key")
        def derive(info):
            return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(master)
        self.key = derive(b"latch-olm-pickle-v1")
        self.payload_key = derive(b"latch-olm-inbox-v1")
        _private_database(self.path)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS owner (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    local TEXT NOT NULL, peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, account TEXT,
                    session TEXT, local_curve TEXT NOT NULL, remote_curve TEXT, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY, session TEXT NOT NULL,
                    envelope TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS inbox (id TEXT PRIMARY KEY, session TEXT NOT NULL,
                    digest TEXT NOT NULL, payload BLOB, expires INTEGER);
                CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, envelope TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS acknowledgements (id TEXT PRIMARY KEY);
            """)
            if "expires" not in {r[1] for r in db.execute("PRAGMA table_info(inbox)")}:
                db.execute("ALTER TABLE inbox ADD COLUMN expires INTEGER")
            db.execute("INSERT OR IGNORE INTO owner VALUES(1,?,?)", (identity.peer_id, peer["peer_id"]))
            row = db.execute("SELECT local,peer FROM owner").fetchone()
            if tuple(row) != (identity.peer_id, peer["peer_id"]):
                raise ValueError("ratchet store identity mismatch")

    @contextmanager
    def _db(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("PRAGMA journal_mode=DELETE")
            with db:
                yield db

    def offer(self, ttl=3600):
        """Create a single-use, signed prekey offer for the pinned peer."""
        if type(ttl) is not int or not 60 <= ttl <= 86400:
            raise ValueError("invalid offer lifetime")
        v = _olm()
        account = v.Account()
        account.generate_one_time_keys(1)
        key = next(iter(account.one_time_keys.values()))
        sid = str(uuid.uuid4())
        expires = int(time.time()) + ttl
        data = {"v": 1, "session": sid, "sender": self.identity.peer_id,
                "recipient": self.peer["peer_id"], "curve": account.curve25519_key.to_base64(),
                "prekey": key.to_base64(), "expires": expires}
        bundle = {**data, "signature": self.identity.sign(_signed(DOMAIN, data)).hex()}
        with self._db() as db:
            db.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= 1000:
                raise ValueError("ratchet session capacity exceeded")
            db.execute("INSERT INTO sessions VALUES(?,?,NULL,?,NULL,?)",
                       (sid, account.pickle(self.key), data["curve"], expires))
        return bundle

    def start(self, bundle):
        """Authenticate the peer's offer and initialize the sending session."""
        fields = {"v", "session", "sender", "recipient", "curve", "prekey", "expires", "signature"}
        if not isinstance(bundle, dict) or set(bundle) != fields or type(bundle["v"]) is not int or bundle["v"] != 1:
            raise ValueError("invalid ratchet offer")
        sid = _uuid(bundle["session"])
        if (bundle["sender"] != self.peer["peer_id"] or bundle["recipient"] != self.identity.peer_id
                or type(bundle["expires"]) is not int or not int(time.time()) < bundle["expires"] <= int(time.time()) + 86400):
            raise ValueError("ratchet offer mismatch or expired")
        _verify(bytes.fromhex(self.peer["signing_key"]), bundle["signature"],
                _signed(DOMAIN, {k: v for k, v in bundle.items() if k != "signature"}))
        v = _olm()
        account = v.Account()
        session = account.create_outbound_session(v.Curve25519PublicKey.from_base64(bundle["curve"]),
                                                   v.Curve25519PublicKey.from_base64(bundle["prekey"]))
        with self._db() as db:
            db.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
            if db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= 1000:
                raise ValueError("ratchet session capacity exceeded")
            db.execute("INSERT INTO sessions VALUES(?,NULL,?,?,?,?)",
                       (sid, session.pickle(self.key), account.curve25519_key.to_base64(),
                        bundle["curve"], bundle["expires"]))
        return sid

    def send(self, sid, text):
        """Advance the ratchet and persist the signed envelope atomically."""
        _uuid(sid)
        if not isinstance(text, str) or not 1 <= len(text.encode("utf-8")) <= 1000:
            raise ValueError("invalid ratchet message size")
        v = _olm()
        mid = str(uuid.uuid4())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT count(*) FROM outbox").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("ratchet outbox capacity exceeded")
            row = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            if not row or not row["session"] or row["expires"] <= int(time.time()):
                raise ValueError("ratchet session unavailable")
            session = v.Session.from_pickle(row["session"], self.key)
            context = {"session": sid, "id": mid, "sender": self.identity.peer_id,
                       "recipient": self.peer["peer_id"], "text": text}
            message = session.encrypt(canonical(context))
            kind, raw = message.to_parts()
            packet = {"type": FORMAT, "session": sid, "curve": row["local_curve"],
                      "kind": kind, "message": _b64(raw)}
            envelope = seal(self.identity, self.peer, self.peer["peer_id"],
                            canonical(packet).decode("ascii"), message_id=mid)
            db.execute("UPDATE sessions SET session=? WHERE id=?", (session.pickle(self.key), sid))
            db.execute("INSERT INTO outbox VALUES(?,?,?)", (mid, sid, canonical(envelope).decode("ascii")))
        return envelope

    def receive(self, envelope):
        """Authenticate, decrypt and journal once. Read via pending() after a crash."""
        import hashlib
        plaintext = open_envelope(envelope, self.peer, self.identity, self.box)
        packet = json.loads(plaintext)
        if not isinstance(packet, dict) or set(packet) != {"type", "session", "curve", "kind", "message"} or packet["type"] != FORMAT:
            raise ValueError("invalid ratchet packet")
        sid, mid = _uuid(packet["session"]), _uuid(envelope["id"])
        if type(packet["kind"]) is not int or packet["kind"] not in (0, 1):
            raise ValueError("invalid Olm message type")
        digest = hashlib.sha256(canonical(envelope)).hexdigest()
        v = _olm()
        if (not isinstance(packet["curve"], str) or len(packet["curve"]) != 43
                or not isinstance(packet["message"], str) or not 1 <= len(packet["message"]) <= 4000):
            raise ValueError("invalid Olm encoding")
        try:
            curve = v.Curve25519PublicKey.from_base64(packet["curve"])
            message = v.AnyOlmMessage.from_parts(packet["kind"], _decode(packet["message"]))
        except (v.DecodeException, v.KeyException, ValueError) as exc:
            raise ValueError("invalid Olm encoding") from exc
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT digest FROM inbox WHERE id=?", (mid,)).fetchone()
            if old:
                if old["digest"] != digest:
                    raise ValueError("conflicting ratchet message")
                return mid
            if db.execute("SELECT count(*) FROM inbox").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("ratchet inbox capacity exceeded")
            row = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            if not row or row["expires"] <= int(time.time()):
                raise ValueError("unknown or expired ratchet session")
            if row["session"]:
                if row["remote_curve"] != packet["curve"]:
                    raise ValueError("ratchet peer key mismatch")
                session = v.Session.from_pickle(row["session"], self.key)
                try:
                    body = session.decrypt(message)
                except (v.OlmDecryptionException, v.DecodeException) as exc:
                    raise ValueError("invalid Olm message") from exc
            else:
                if packet["kind"] != 0:
                    raise ValueError("expected Olm prekey message")
                account = v.Account.from_pickle(row["account"], self.key)
                try:
                    session, body = account.create_inbound_session(curve, message.to_pre_key())
                except (v.OlmDecryptionException, v.SessionCreationException, v.DecodeException, v.KeyException) as exc:
                    raise ValueError("invalid Olm prekey message") from exc
            context = json.loads(body)
            if (not isinstance(context, dict) or set(context) != {"session", "id", "sender", "recipient", "text"}
                    or (context["session"], context["id"], context["sender"], context["recipient"]) !=
                    (sid, mid, self.peer["peer_id"], self.identity.peer_id)
                    or not isinstance(context["text"], str) or not 1 <= len(context["text"].encode()) <= 1000):
                raise ValueError("ratchet context mismatch")
            nonce = os.urandom(12)
            stored = nonce + AESGCM(self.payload_key).encrypt(nonce, context["text"].encode(), mid.encode())
            db.execute("UPDATE sessions SET account=NULL,session=?,remote_curve=? WHERE id=?",
                       (session.pickle(self.key), packet["curve"], sid))
            db.execute("INSERT INTO inbox(id,session,digest,payload,expires) VALUES(?,?,?,?,?)",
                       (mid, sid, digest, stored, envelope["expires"]))
            receipt = seal(self.identity, self.peer, self.peer["peer_id"],
                           canonical({"type": ACK, "id": mid}).decode("ascii"))
            db.execute("INSERT INTO receipts(id,envelope) VALUES(?,?)", (mid, canonical(receipt).decode("ascii")))
        return mid

    def accept_ack(self, envelope):
        """Accept only a signed peer receipt for an existing outbound envelope."""
        data = json.loads(open_envelope(envelope, self.peer, self.identity, self.box))
        if not isinstance(data, dict) or set(data) != {"type", "id"} or data["type"] != ACK:
            raise ValueError("invalid ratchet receipt")
        mid = _uuid(data["id"])
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM outbox WHERE id=?", (mid,)).fetchone():
                raise ValueError("unknown ratchet receipt")
            db.execute("INSERT OR IGNORE INTO acknowledgements VALUES(?)", (mid,))
        return mid

    def receipt_queue(self):
        """Return due signed receipts; publication can safely be retried."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            rows = db.execute("SELECT id,envelope FROM receipts WHERE attempts<12 AND due<=? ORDER BY due,rowid LIMIT 100",
                              (now,)).fetchall()
            result = []
            for row in rows:
                envelope = json.loads(row["envelope"])
                if envelope["expires"] <= now:
                    db.execute("UPDATE receipts SET attempts=12 WHERE id=?", (row["id"],))
                else:
                    result.append((row["id"], envelope))
            return result

    def receipt_published(self, mid, *, failed=False):
        _uuid(mid)
        with self._db() as db:
            db.execute("UPDATE receipts SET attempts=attempts+1,due=? WHERE id=? AND attempts<12",
                       (int(time.time()) + (30 if failed else 60), mid))

    def status(self, mid):
        _uuid(mid)
        with self._db() as db:
            row = db.execute("SELECT envelope FROM outbox WHERE id=?", (mid,)).fetchone()
            if not row:
                raise ValueError("unknown outbound message")
            acked = bool(db.execute("SELECT 1 FROM acknowledgements WHERE id=?", (mid,)).fetchone())
        expired = json.loads(row["envelope"])["expires"] <= int(time.time())
        return {"id": mid, "receipt": "received" if acked else "expired" if expired else "pending"}

    def pending(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid inbox limit")
        with self._db() as db:
            rows = db.execute("SELECT id,session,payload FROM inbox WHERE payload IS NOT NULL ORDER BY rowid LIMIT ?",
                              (limit,)).fetchall()
        result = []
        for row in rows:
            blob = row["payload"]
            text = AESGCM(self.payload_key).decrypt(blob[:12], blob[12:], row["id"].encode()).decode()
            result.append({"id": row["id"], "session": row["session"], "text": text})
        return result

    def outbox(self, limit=100):
        """Discover persisted sends after a caller crash without exposing plaintext."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid outbox limit")
        with self._db() as db:
            rows = db.execute("SELECT id FROM outbox ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
        return [self.status(row["id"]) for row in rows]

    def prune(self):
        """Remove only expired, completed records; retain unprocessed data."""
        now = int(time.time())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            sent = [r["id"] for r in db.execute("SELECT o.id,o.envelope FROM outbox o JOIN acknowledgements a ON a.id=o.id")
                    if json.loads(r["envelope"])["expires"] <= now]
            for mid in sent:
                db.execute("DELETE FROM acknowledgements WHERE id=?", (mid,))
                db.execute("DELETE FROM outbox WHERE id=?", (mid,))
            received = db.execute("DELETE FROM inbox WHERE payload IS NULL AND expires<=?", (now,)).rowcount
            receipts = [r["id"] for r in db.execute("SELECT id,envelope FROM receipts")
                        if json.loads(r["envelope"])["expires"] <= now]
            for mid in receipts:
                db.execute("DELETE FROM receipts WHERE id=?", (mid,))
        return {"outbox": len(sent), "inbox": received, "receipts": len(receipts)}

    def complete(self, mid):
        _uuid(mid)
        with self._db() as db:
            if not db.execute("UPDATE inbox SET payload=NULL WHERE id=?", (mid,)).rowcount:
                raise ValueError("unknown ratchet message")

    def envelope(self, mid):
        _uuid(mid)
        with self._db() as db:
            row = db.execute("SELECT envelope FROM outbox WHERE id=?", (mid,)).fetchone()
        if not row:
            raise ValueError("unknown outbound message")
        return json.loads(row["envelope"])


def main():
    import argparse
    import sys
    from .channel import Channel
    parser = argparse.ArgumentParser(description="Explicit Olm ratchet for a paired Latch channel")
    parser.add_argument("--state", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("offer").add_argument("--ttl", type=int, default=3600)
    sub.add_parser("start")
    sub.add_parser("send").add_argument("session")
    sub.add_parser("publish").add_argument("id")
    sub.add_parser("poll")
    sub.add_parser("publish-acks")
    sub.add_parser("status").add_argument("id")
    sub.add_parser("pending")
    sub.add_parser("outbox")
    sub.add_parser("prune")
    sub.add_parser("complete").add_argument("id")
    args = parser.parse_args()
    try:
        channel = Channel(args.state)
        if not channel.peer:
            raise ValueError("pair the channel first")
        store = RatchetStore(channel.root / "ratchet", channel.identity, channel.box, channel.peer)
        if args.command == "offer":
            result = store.offer(args.ttl)
        elif args.command == "start":
            raw = sys.stdin.read(8193)
            if len(raw) > 8192:
                raise ValueError("offer too large")
            result = {"session": store.start(json.loads(raw))}
        elif args.command == "send":
            text = sys.stdin.read(1001)
            envelope = store.send(args.session, text)
            result = {"id": envelope["id"], "status": "queued"}
        elif args.command == "publish":
            envelope = store.envelope(args.id)
            channel.transport.publish(channel.config["topic"], envelope, channel.public)
            result = {"id": args.id, "status": "transport_accepted"}
        elif args.command == "poll":
            from cryptography.exceptions import InvalidTag
            ids, rejected = [], 0
            for _, envelope in channel.transport.read_events(channel.config["topic"],
                    channel.identity.peer_id, {channel.peer["peer_id"]: channel.peer}):
                try:
                    packet = json.loads(open_envelope(envelope, channel.peer, channel.identity, channel.box))
                    if isinstance(packet, dict) and packet.get("type") == ACK:
                        store.accept_ack(envelope)
                    elif isinstance(packet, dict) and packet.get("type") == FORMAT:
                        ids.append(store.receive(envelope))
                except (ValueError, TypeError, KeyError, RecursionError, InvalidTag):
                    rejected += 1
                    continue
            result = {"ids": list(dict.fromkeys(ids)), "rejected": rejected}
        elif args.command == "publish-acks":
            count, failed = 0, 0
            for mid, envelope in store.receipt_queue():
                try:
                    channel.transport.publish(channel.config["topic"], envelope, channel.public)
                except (PermissionError, ssl.SSLError):
                    raise
                except (OSError, ValueError) as exc:
                    if (isinstance(exc, urllib.error.HTTPError) and exc.code in (401, 403)
                            or isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError)):
                        raise
                    store.receipt_published(mid, failed=True)
                    failed += 1
                    continue
                store.receipt_published(mid)
                count += 1
            result = {"published": count, "failed": failed}
        elif args.command == "status":
            result = store.status(args.id)
        elif args.command == "pending":
            result = {"messages": store.pending()}
        elif args.command == "outbox":
            result = {"messages": store.outbox()}
        elif args.command == "prune":
            result = store.prune()
        else:
            store.complete(args.id)
            result = {"id": args.id, "status": "completed"}
        print(json.dumps(result))
    except Exception:
        print("Latch ratchet operation failed. Check local configuration and session state.", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
