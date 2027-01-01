"""Private HTTPS mailbox with signed HPKE envelopes and pinned peer identities."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from .identity import Identity, peer_id_from_public_key

_SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MAX_BODY = 16384
_MAX_TEXT = 4096
_TTL = 86400


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _require(condition):
    if not condition:
        raise ValueError("invalid request")


def _hex(value, size):
    _require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % (size * 2), value))
    return bytes.fromhex(value)


def _signed(domain, value):
    return domain + b"\n" + canonical(value)


def _verify(key, signature, data):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(_hex(signature, 64), data)
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("invalid signature") from exc


def descriptor(identity, box_key):
    data = {"v": 1, "peer_id": identity.peer_id,
            "signing_key": identity.public_key_bytes.hex(),
            "encryption_key": box_key.public_key().public_bytes_raw().hex()}
    return {**data, "signature": identity.sign(_signed(b"latch-mail-key-v1", data)).hex()}


def verify_descriptor(value, expected_peer_id):
    _require(isinstance(value, dict) and set(value) ==
             {"v", "peer_id", "signing_key", "encryption_key", "signature"})
    _require(type(value["v"]) is int and value["v"] == 1 and
             isinstance(expected_peer_id, str) and _HEX.fullmatch(expected_peer_id))
    signing_key = _hex(value["signing_key"], 32)
    _hex(value["encryption_key"], 32)
    _require(value["peer_id"] == expected_peer_id == peer_id_from_public_key(signing_key))
    _verify(signing_key, value["signature"],
            _signed(b"latch-mail-key-v1", {k: v for k, v in value.items() if k != "signature"}))
    return value


def _metadata(sender, recipient, message_id, created, expires):
    return {"v": 1, "sender": sender, "recipient": recipient, "id": message_id,
            "created": created, "expires": expires}


def seal(identity, recipient_descriptor, expected_peer_id, message, *, message_id=None, now=None):
    target = verify_descriptor(recipient_descriptor, expected_peer_id)
    _require(isinstance(message, str) and 0 < len(message.encode("utf-8")) <= _MAX_TEXT)
    now = int(time.time()) if now is None else now
    mid = str(uuid.uuid4()) if message_id is None else message_id
    meta = _metadata(identity.peer_id, expected_peer_id, mid, now, now + _TTL)
    ciphertext = _SUITE.encrypt(message.encode("utf-8"),
                                X25519PublicKey.from_public_bytes(_hex(target["encryption_key"], 32)),
                                info=_signed(b"latch-mail-hpke-v1", meta))
    data = {**meta, "ciphertext": base64.b64encode(ciphertext).decode("ascii")}
    result = {**data, "signature": identity.sign(_signed(b"latch-mail-envelope-v1", data)).hex()}
    _require(isinstance(mid, str) and str(uuid.UUID(mid)) == mid and uuid.UUID(mid).version == 4)
    return result


def verify_envelope(value, sender_descriptor, *, now=None):
    _require(isinstance(value, dict) and set(value) ==
             {"v", "sender", "recipient", "id", "created", "expires", "ciphertext", "signature"})
    sender = value["sender"]
    verify_descriptor(sender_descriptor, sender)
    _hex(value["recipient"], 32)
    _require(type(value["v"]) is int and value["v"] == 1)
    _require(isinstance(value["id"], str) and str(uuid.UUID(value["id"])) == value["id"]
             and uuid.UUID(value["id"]).version == 4)
    created, expires = value["created"], value["expires"]
    now = int(time.time()) if now is None else now
    _require(type(created) is int and type(expires) is int and
             created <= now + 60 and now < expires and 0 < expires - created <= _TTL)
    encoded = value["ciphertext"]
    _require(isinstance(encoded, str) and len(encoded) <= 5600)
    raw = base64.b64decode(encoded, validate=True)
    _require(48 < len(raw) <= _MAX_TEXT + 48 and base64.b64encode(raw).decode("ascii") == encoded)
    _verify(_hex(sender_descriptor["signing_key"], 32), value["signature"],
            _signed(b"latch-mail-envelope-v1", {k: v for k, v in value.items() if k != "signature"}))
    return raw


def open_envelope(value, sender_descriptor, recipient_identity, box_key, *, now=None):
    raw = verify_envelope(value, sender_descriptor, now=now)
    _require(value["recipient"] == recipient_identity.peer_id)
    meta = {k: v for k, v in value.items() if k not in ("ciphertext", "signature")}
    return _SUITE.decrypt(raw, box_key, info=_signed(b"latch-mail-hpke-v1", meta)).decode("utf-8")


def request_bytes(path, peer, timestamp, nonce, body):
    return _signed(b"latch-mail-http-v1", {"method": "POST", "path": path, "peer": peer,
                   "time": timestamp, "nonce": nonce, "body_sha256": hashlib.sha256(body).hexdigest()})


def signed_headers(identity, path, body, *, timestamp=None, nonce=None):
    timestamp = int(time.time()) if timestamp is None else timestamp
    nonce = secrets.token_hex(32) if nonce is None else nonce
    signature = identity.sign(request_bytes(path, identity.peer_id, timestamp, nonce, body)).hex()
    return {"Content-Type": "application/json", "X-Latch-Peer": identity.peer_id,
            "X-Latch-Time": str(timestamp), "X-Latch-Nonce": nonce, "X-Latch-Signature": signature}


def _private_database(path):
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        info = os.lstat(path)
        _require(stat.S_ISREG(info.st_mode))
        if os.name == "posix":
            _require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0)
    else:
        os.close(fd)


class MailStore:
    def __init__(self, path):
        self.path = str(path)
        _private_database(self.path)
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS nonces (
                    peer TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL,
                    PRIMARY KEY(peer, nonce));
                CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(expires);
                CREATE TABLE IF NOT EXISTS messages (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL,
                    recipient TEXT NOT NULL, id TEXT NOT NULL, expires INTEGER NOT NULL,
                    digest TEXT NOT NULL, envelope TEXT, UNIQUE(sender, id));
                CREATE INDEX IF NOT EXISTS mailbox_recipient ON messages(recipient, seq);
                CREATE INDEX IF NOT EXISTS message_expiry ON messages(expires);
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def consume_nonce(self, peer, nonce, timestamp, now):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM nonces WHERE expires < ?", (now,))
            _require(db.execute("SELECT COUNT(*) FROM nonces").fetchone()[0] < 100000)
            db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (peer, nonce, timestamp + 61))
            db.commit()

    def put(self, value):
        encoded = canonical(value).decode("ascii")
        digest = hashlib.sha256(encoded.encode("ascii")).hexdigest()
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM messages WHERE expires <= ?", (int(time.time()),))
            existing = db.execute("SELECT seq, digest FROM messages WHERE sender=? AND id=?",
                                  (value["sender"], value["id"])).fetchone()
            if existing:
                _require(existing[1] == digest)
                db.commit()
                return existing[0]
            _require(db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] < 100000)
            cursor = db.execute("INSERT INTO messages(sender,recipient,id,expires,digest,envelope)"
                                " VALUES(?,?,?,?,?,?)", (value["sender"], value["recipient"], value["id"],
                                                       value["expires"], digest, encoded))
            db.commit()
            return cursor.lastrowid

    def poll(self, peer, after, limit):
        with closing(self.connect()) as db:
            rows = db.execute("SELECT seq,envelope FROM messages WHERE recipient=? AND seq>?"
                              " AND expires>? AND envelope IS NOT NULL ORDER BY seq LIMIT ?",
                              (peer, after, int(time.time()), limit)).fetchall()
        return [{"seq": seq, "envelope": json.loads(envelope)} for seq, envelope in rows]

    def ack(self, peer, seq):
        with closing(self.connect()) as db:
            cursor = db.execute("UPDATE messages SET envelope=NULL WHERE recipient=? AND seq=?",
                                (peer, seq))
            _require(cursor.rowcount == 1)


class InboxJournal:
    """Durable duplicate suppression for a single recipient's application."""

    def __init__(self, path):
        self.path = str(path)
        _private_database(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS accepted (recipient TEXT, sender TEXT, id TEXT,"
                       " expires INTEGER NOT NULL, PRIMARY KEY(recipient,sender,id))")
            db.commit()

    def accept(self, envelope, sender_descriptor, recipient_identity, box_key):
        """Return plaintext once, or None for a duplicate. Claim precedes application processing."""
        plaintext = open_envelope(envelope, sender_descriptor, recipient_identity, box_key)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("DELETE FROM accepted WHERE expires <= ?", (int(time.time()),))
            cursor = db.execute("INSERT OR IGNORE INTO accepted VALUES (?,?,?,?)",
                                (recipient_identity.peer_id, envelope["sender"], envelope["id"],
                                 envelope["expires"]))
            db.commit()
            return plaintext if cursor.rowcount == 1 else None


def load_peers(config):
    _require(isinstance(config, dict) and config)
    peers = {}
    for peer, entry in config.items():
        _require(isinstance(entry, dict) and set(entry) == {"descriptor", "permissions", "recipients"})
        verify_descriptor(entry["descriptor"], peer)
        _require(isinstance(entry["permissions"], list) and
                 all(p in ("send", "receive") for p in entry["permissions"]))
        _require(isinstance(entry["recipients"], list) and
                 all(isinstance(p, str) and _HEX.fullmatch(p) for p in entry["recipients"]))
        peers[peer] = entry
    _require(all(target in peers for entry in peers.values() for target in entry["recipients"]))
    return peers


class SecureMailServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store, peers, tls_context, workers=16):
        self.store = store
        self.peers = load_peers(peers)
        self.tls_context = tls_context
        self.slots = threading.BoundedSemaphore(workers)
        self.rate_lock = threading.Lock()
        self.rates = {}
        super().__init__(address, _Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            with self.tls_context.wrap_socket(request, server_side=True) as tls:
                super().process_request_thread(tls, client_address)
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass

    def rate_check(self, peer, now):
        with self.rate_lock:
            window, count = self.rates.get(peer, (now // 60, 0))
            if window != now // 60:
                count = 0
            _require(count < 120)
            self.rates[peer] = (now // 60, count + 1)


class _Handler(BaseHTTPRequestHandler):
    server_version = "Latch"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _reply(self, status, data):
        body = canonical(data)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _header(self, name):
        values = self.headers.get_all(name, [])
        _require(len(values) == 1)
        return values[0]

    def do_POST(self):
        try:
            _require(not self.headers.get_all("Transfer-Encoding"))
            _require(self._header("Content-Type") == "application/json")
            length = self._header("Content-Length")
            _require(re.fullmatch(r"[0-9]{1,5}", length) and 0 < int(length) <= _MAX_BODY)
            body = self.rfile.read(int(length))
            _require(len(body) == int(length))
            peer = self._header("X-Latch-Peer")
            _hex(peer, 32)
            entry = self.server.peers.get(peer)
            _require(entry is not None)
            ts = self._header("X-Latch-Time")
            _require(re.fullmatch(r"[0-9]{1,12}", ts))
            timestamp = int(ts)
            now = int(time.time())
            _require(abs(now - timestamp) <= 60)
            nonce = self._header("X-Latch-Nonce")
            _hex(nonce, 32)
            _verify(_hex(entry["descriptor"]["signing_key"], 32), self._header("X-Latch-Signature"),
                    request_bytes(self.path, peer, timestamp, nonce, body))
            self.server.rate_check(peer, now)
            self.server.store.consume_nonce(peer, nonce, timestamp, now)
            required = {"/v1/send": "send", "/v1/poll": "receive", "/v1/ack": "receive"}.get(self.path)
            _require(required is not None and required in entry["permissions"])
            data = json.loads(body)
            _require(isinstance(data, dict))
            if self.path == "/v1/send":
                _require(set(data) == {"envelope"})
                envelope = data["envelope"]
                verify_envelope(envelope, entry["descriptor"], now=now)
                _require(envelope["sender"] == peer and envelope["recipient"] in entry["recipients"])
                result = {"seq": self.server.store.put(envelope)}
            elif self.path == "/v1/poll":
                _require(set(data) == {"after", "limit"} and type(data["after"]) is int and
                         0 <= data["after"] < 2**63 and type(data["limit"]) is int and 1 <= data["limit"] <= 20)
                result = {"messages": self.server.store.poll(peer, data["after"], data["limit"])}
            else:
                _require(set(data) == {"seq"} and type(data["seq"]) is int and 0 < data["seq"] < 2**63)
                self.server.store.ack(peer, data["seq"])
                result = {"ok": True}
            self._reply(200, result)
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError, sqlite3.Error, OSError):
            self._reply(403, {"error": "request denied"})

    def do_GET(self):
        self._reply(405, {"error": "method not allowed"})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SecureMailClient:
    def __init__(self, origin, identity, *, ca_file=None):
        parsed = urllib.parse.urlsplit(origin)
        _require(parsed.scheme == "https" and parsed.hostname and not parsed.username and
                 not parsed.password and parsed.path in ("", "/") and not parsed.query and not parsed.fragment)
        self.origin = origin.rstrip("/")
        self.identity = identity
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def request(self, path, data):
        _require(path in ("/v1/send", "/v1/poll", "/v1/ack"))
        body = canonical(data)
        _require(len(body) <= _MAX_BODY)
        req = urllib.request.Request(self.origin + path, data=body, method="POST",
                                     headers=signed_headers(self.identity, path, body))
        with self.opener.open(req, timeout=8) as response:
            raw = response.read(160001)
            _require(len(raw) <= 160000)
            return json.loads(raw)

    def send(self, recipient_descriptor, expected_peer_id, message):
        return self.request("/v1/send", {"envelope": seal(self.identity, recipient_descriptor,
                                                         expected_peer_id, message)})["seq"]

    def poll(self, *, after=0, limit=20):
        return self.request("/v1/poll", {"after": after, "limit": limit})["messages"]

    def ack(self, seq):
        return self.request("/v1/ack", {"seq": seq})


def server_tls(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    return context


def _load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _new_file(path, data, *, private=False):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def _box_key(path):
    return X25519PrivateKey.from_private_bytes(_hex(_load_json(path)["private_key"], 32))


def main():
    parser = argparse.ArgumentParser(description="Private HTTPS mailbox for Latch agents")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create an identity, encryption key and public descriptor")
    init.add_argument("--identity", required=True)
    init.add_argument("--box-key", required=True)
    init.add_argument("--descriptor", required=True)
    serve = commands.add_parser("serve", help="Serve an operator-configured mailbox")
    serve.add_argument("--config", required=True)
    serve.add_argument("--database", required=True)
    serve.add_argument("--tls-cert", required=True)
    serve.add_argument("--tls-key", required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8443)
    for name in ("send", "poll", "ack"):
        command = commands.add_parser(name)
        command.add_argument("--identity", required=True)
        command.add_argument("--url", required=True)
        command.add_argument("--ca-file")
        if name == "send":
            command.add_argument("--descriptor", required=True)
            command.add_argument("--peer-id", required=True, help="Recipient ID verified out of band")
        elif name == "poll":
            command.add_argument("--box-key", required=True)
            command.add_argument("--config", required=True, help="Pinned peer configuration")
            command.add_argument("--after", type=int, default=0)
        else:
            command.add_argument("--seq", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.command == "init":
            identity = Identity.generate()
            key = X25519PrivateKey.generate()
            identity.save(args.identity)
            _new_file(args.box_key, {"private_key": key.private_bytes_raw().hex()}, private=True)
            _new_file(args.descriptor, descriptor(identity, key))
            print(identity.peer_id)
        elif args.command == "serve":
            with SecureMailServer((args.host, args.port), MailStore(args.database),
                                  _load_json(args.config), server_tls(args.tls_cert, args.tls_key)) as server:
                server.serve_forever()
        else:
            identity = Identity.load(args.identity)
            client = SecureMailClient(args.url, identity, ca_file=args.ca_file)
            if args.command == "send":
                print(json.dumps({"seq": client.send(_load_json(args.descriptor), args.peer_id,
                                                    sys.stdin.read(_MAX_TEXT + 1))}))
            elif args.command == "poll":
                peers = load_peers(_load_json(args.config))
                key = _box_key(args.box_key)
                result = []
                for item in client.poll(after=args.after):
                    envelope = item["envelope"]
                    text = open_envelope(envelope, peers[envelope["sender"]]["descriptor"], identity, key)
                    result.append({"seq": item["seq"], "id": envelope["id"], "sender": envelope["sender"], "text": text})
                print(json.dumps({"messages": result}))
            else:
                print(json.dumps(client.ack(args.seq)))
    except (ValueError, KeyError, TypeError, OSError, InvalidTag, sqlite3.Error, urllib.error.URLError) as exc:
        parser.exit(1, "secure-mail operation failed: " + type(exc).__name__ + "\n")
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
