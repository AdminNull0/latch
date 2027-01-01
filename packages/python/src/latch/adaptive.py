"""Opt-in transport routing. Routing never changes the signed envelope or peer pin."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error

from .iroh_bridge import inbox, request_send
from .ntfy_transport import NtfyTransport
from .secure_mail import _private_database, canonical, verify_envelope

SUPPORTED = ("iroh", "ntfy")


def validate_privacy(root, routes):
    """Optional local policy. An invalid or unavailable policy fails closed."""
    path = Path(root) / "privacy.json"
    if not os.path.lexists(path):
        return
    policy = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(policy, dict) or set(policy) != {"v", "allowed_routes"}
            or type(policy["v"]) is not int or policy["v"] != 1
            or not isinstance(policy["allowed_routes"], list) or not policy["allowed_routes"]
            or any(type(r) is not str or r not in SUPPORTED for r in policy["allowed_routes"])
            or len(set(policy["allowed_routes"])) != len(policy["allowed_routes"])
            or any(r not in policy["allowed_routes"] for r in routes)):
        raise ValueError("transport routes violate local privacy policy")


def validate_routes(value):
    if (not isinstance(value, dict) or set(value) != {"v", "routes"} or type(value["v"]) is not int or value["v"] != 1
            or not isinstance(value["routes"], list) or not value["routes"]
            or len(value["routes"]) > len(SUPPORTED)
            or any(type(x) is not str or x not in SUPPORTED for x in value["routes"])
            or len(set(value["routes"])) != len(value["routes"])):
        raise ValueError("invalid transport routes")
    return value["routes"]


class AdaptiveTransport:
    """Routes are locally authorized. A transport receipt never replaces a Latch ACK."""
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.routes = validate_routes(json.loads((self.root / "routes.json").read_text(encoding="utf-8")))
        validate_privacy(self.root, self.routes)
        self.ntfy = NtfyTransport()
        self.path = self.root / "routes.sqlite"
        _private_database(self.path)
        self.worker = None
        with closing(self.db()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS health (
                    route TEXT NOT NULL, direction TEXT NOT NULL, until INTEGER NOT NULL,
                    failures INTEGER NOT NULL, PRIMARY KEY(route,direction));
                CREATE TABLE IF NOT EXISTS delivery (
                    id TEXT PRIMARY KEY, turn INTEGER NOT NULL, last INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts (
                    seq INTEGER PRIMARY KEY, id TEXT NOT NULL, route TEXT NOT NULL,
                    outcome TEXT NOT NULL, elapsed_ms INTEGER NOT NULL, at INTEGER NOT NULL);
            """)

    def db(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _url(self, topic):
        return self.ntfy._url(topic)

    def start(self):
        if "iroh" in self.routes and (self.worker is None or self.worker.poll() is not None):
            self.worker = subprocess.Popen(
                [sys.executable, "-m", "latch.iroh_bridge", "serve", str(self.root)],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def close(self):
        if self.worker is not None:
            if self.worker.stdin:
                self.worker.stdin.close()
            try:
                self.worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.worker.kill()
                self.worker.wait()
            self.worker = None

    def _available(self, route, direction):
        with closing(self.db()) as db:
            row = db.execute("SELECT until FROM health WHERE route=? AND direction=?", (route, direction)).fetchone()
        return not row or row[0] <= int(time.time())

    def _failed(self, route, direction, retry_after=None):
        with closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT failures FROM health WHERE route=? AND direction=?", (route, direction)).fetchone()
            count = min(8, (row[0] if row else 0) + 1)
            delay = max(min(60, 5 * 2 ** (count - 1)), retry_after or 0)
            db.execute("INSERT OR REPLACE INTO health VALUES (?,?,?,?)",
                       (route, direction, int(time.time()) + delay, count))

    def _ok(self, route, direction):
        with closing(self.db()) as db, db:
            db.execute("DELETE FROM health WHERE route=? AND direction=?", (route, direction))

    def _record(self, message_id, route, outcome, started):
        # Store transport metadata only. Acceptance is distinct from a signed Latch ACK.
        with closing(self.db()) as db, db:
            db.execute("INSERT INTO attempts(id,route,outcome,elapsed_ms,at) VALUES(?,?,?,?,?)",
                       (message_id, route, outcome, int((time.monotonic() - started) * 1000), int(time.time())))
            db.execute("DELETE FROM attempts WHERE seq <= (SELECT coalesce(max(seq),0)-10000 FROM attempts)")

    @staticmethod
    def _retry_after(exc):
        if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError):
            raise PermissionError("transport TLS verification failed") from exc
        if isinstance(exc, urllib.error.HTTPError):
            if exc.code in (401, 403):
                raise PermissionError("transport access denied") from exc
            if exc.code not in (408, 429) and exc.code < 500:
                raise ValueError("transport request rejected") from exc
            try:
                return max(0, int(exc.headers.get("Retry-After", "3600" if exc.code == 429 else "0")))
            except (TypeError, ValueError):
                return 3600 if exc.code == 429 else 0
        if isinstance(exc, PermissionError):
            raise exc
        return 0

    def publish(self, topic, envelope, sender_descriptor):
        self._url(topic)
        verify_envelope(envelope, sender_descriptor)
        raw = canonical(envelope)
        if len(raw) > 4096:
            raise ValueError("message too large")
        with closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT turn FROM delivery WHERE id=?", (envelope["id"],)).fetchone()
            turn = row[0] if row else 0
            db.execute("INSERT OR REPLACE INTO delivery VALUES (?,?,?)", (envelope["id"], turn + 1, int(time.time())))
            db.execute("DELETE FROM delivery WHERE last<?", (int(time.time()) - 86400,))
        # Two attempts per route allow recovery from transient delivery loss.
        offset = (turn // 2) % len(self.routes)
        routes = self.routes[offset:] + self.routes[:offset]
        for route in routes:
            if not self._available(route, "send"):
                continue
            started = time.monotonic()
            try:
                if route == "ntfy":
                    result = self.ntfy.publish(topic, envelope, sender_descriptor)
                else:
                    if (self.root / "iroh-requests.sqlite").exists():
                        request_send(self.root, raw, wait_seconds=8 if "ntfy" in self.routes else 25)
                    else:
                        proc = subprocess.run([sys.executable, "-m", "latch.iroh_bridge", "send", str(self.root)],
                                              input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
                        if proc.returncode == 2:
                            raise ValueError("Iroh rejected the signed envelope")
                        if proc.returncode:
                            raise OSError("Iroh unavailable")
                    result = envelope["id"]
                self._ok(route, "send")
                self._record(envelope["id"], route, "accepted", started)
                return result
            except subprocess.TimeoutExpired:
                self._failed(route, "send")
                self._record(envelope["id"], route, "timeout", started)
            except OSError as exc:
                try:
                    delay = self._retry_after(exc)
                except (PermissionError, ValueError):
                    self._record(envelope["id"], route, "denied", started)
                    raise
                self._failed(route, "send", delay)
                self._record(envelope["id"], route, "unavailable", started)
            except ValueError:
                self._record(envelope["id"], route, "denied", started)
                raise
        raise OSError("no authorized transport available")

    def read_events(self, topic, recipient, trusted):
        self._url(topic)
        events = []
        successes = 0
        for route in self.routes:
            if not self._available(route, "read"):
                continue
            try:
                if route == "ntfy":
                    items = self.ntfy.read_events(topic, recipient, trusted)
                else:
                    items = []
                    if (self.root / "iroh-inbox.sqlite").exists():
                        with closing(inbox(self.root)) as db:
                            rows = db.execute("SELECT id,revision,envelope FROM inbox WHERE expires>? ORDER BY rowid LIMIT 4096",
                                              (int(time.time()),)).fetchall()
                        for message_id, revision, encoded in rows:
                            env = json.loads(encoded)
                            peer = trusted.get(env.get("sender"))
                            if peer and env.get("recipient") == recipient:
                                verify_envelope(env, peer)
                                items.append((message_id + ":" + str(revision), env))
                events.extend((route + ":" + str(event), env) for event, env in items)
                successes += 1
                self._ok(route, "read")
            except OSError as exc:
                self._failed(route, "read", self._retry_after(exc))
        if not successes:
            raise OSError("no authorized transport available")
        return events
