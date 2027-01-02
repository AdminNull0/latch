"""Bounded Iroh adapter. Only verified envelopes from the pinned peer enter the inbox."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import struct
import sys
import time
import uuid

from .identity import Identity
from .secure_mail import (_box_key, _private_database, canonical, descriptor,
                          verify_descriptor, verify_envelope)

ALPN = b"latch-mail/1"
LIMIT = 4096
N0_RELAYS = tuple("https://" + host + "/" for host in (
    "use1-1.relay.n0.iroh.link.", "usw1-1.relay.n0.iroh.link.",
    "euc1-1.relay.n0.iroh.link.", "aps1-1.relay.n0.iroh.link."))


def material(root):
    root = Path(root)
    identity = Identity.load(root / "identity.json")
    public = descriptor(identity, _box_key(root / "box.json"))
    config = json.loads((root / "channel.json").read_text(encoding="utf-8"))
    peer = verify_descriptor(json.loads((root / "peer.json").read_text(encoding="utf-8")), config["peer_id"])
    return identity, public, peer


def inbox(root):
    path = Path(root) / "iroh-inbox.sqlite"
    _private_database(path)
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS inbox (id TEXT PRIMARY KEY, envelope TEXT NOT NULL, expires INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 1)")
    if "revision" not in {row[1] for row in db.execute("PRAGMA table_info(inbox)")}:
        db.execute("ALTER TABLE inbox ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
    db.commit()
    return db


def requests(root):
    path = Path(root) / "iroh-requests.sqlite"
    _private_database(path)
    db = sqlite3.connect(path, timeout=3)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("""CREATE TABLE IF NOT EXISTS requests (
        id TEXT PRIMARY KEY, envelope BLOB NOT NULL, deadline REAL NOT NULL,
        state TEXT NOT NULL, created REAL NOT NULL)""")
    db.execute("CREATE TABLE IF NOT EXISTS relay_hints (peer TEXT PRIMARY KEY, relay TEXT NOT NULL)")
    db.commit()
    return db


def request_send(root, raw, *, wait_seconds=8):
    """Reuse an in-flight send when the router retries or starts a fallback."""
    request_id = json.loads(raw)["id"]
    deadline = time.time() + 30
    wait_until = time.time() + wait_seconds
    with closing(requests(root)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM requests WHERE deadline<?", (time.time() - 60,))
        old = db.execute("SELECT state,created,deadline FROM requests WHERE id=?", (request_id,)).fetchone()
        if old and old[0] in ("pending", "running") and old[2] > time.time():
            pass
        elif old and old[0] == "accepted" and old[1] > time.time() - 15:
            return
        else:
            if db.execute("SELECT count(*) FROM requests WHERE state IN ('pending','running') AND deadline>?",
                          (time.time(),)).fetchone()[0] >= 128:
                raise OSError("Iroh request queue full")
            db.execute("INSERT OR REPLACE INTO requests VALUES(?,?,?,'pending',?)",
                       (request_id, raw, deadline, time.time()))
    with closing(requests(root)) as db:
        while time.time() < wait_until:
            row = db.execute("SELECT state FROM requests WHERE id=?", (request_id,)).fetchone()
            if row and row[0] == "accepted":
                return
            if row and row[0] == "denied":
                raise ValueError("Iroh rejected the signed envelope")
            if not row or row[0].startswith("failed"):
                raise OSError("Iroh unavailable")
            time.sleep(0.1)
    # A slow primary may finish after fallback starts. Both copies share a signed ID.
    raise TimeoutError("Iroh deadline")


async def connect_peer(ep, peer, root):
    import iroh
    peer_id = iroh.EndpointId.from_string(peer["signing_key"])
    async def dial(relay):
        addr = iroh.EndpointAddr(id=peer_id, relay_url=relay, addresses=[])
        return await ep.connect(addr, ALPN)
    with closing(requests(root)) as db:
        row = db.execute("SELECT relay FROM relay_hints WHERE peer=?", (peer["peer_id"],)).fetchone()
    relays = list(N0_RELAYS)
    preferred = row[0] if row and row[0] in relays else None
    if preferred:
        relays.remove(preferred)
        relays.insert(0, preferred)
    home = ep.addr().relay_url()
    if home:
        normalized = home.rstrip("/").rstrip(".")
        for relay in list(relays):
            if relay.rstrip("/").rstrip(".") == normalized and relay != preferred:
                relays.remove(relay)
                relays.insert(1 if preferred else 0, relay)
                break
    if preferred:
        try:
            async with asyncio.timeout(5):
                return await dial(preferred)
        except Exception:
            relays.remove(preferred)
    if home:
        for relay in list(relays):
            if relay.rstrip("/").rstrip(".") == home.rstrip("/").rstrip("."):
                try:
                    async with asyncio.timeout(5):
                        conn = await dial(relay)
                    with closing(requests(root)) as db, db:
                        db.execute("INSERT OR REPLACE INTO relay_hints VALUES(?,?)", (peer["peer_id"], relay))
                    return conn
                except Exception:
                    relays.remove(relay)
                break
    try:
        async with asyncio.timeout(1):
            return await dial(None)
    except Exception:
        pass  # Discovery can be unavailable even when a public relay is reachable.
    # Concurrent dials to the same peer may share an underlying connection.
    # Sequential attempts avoid closing a connection selected by another dial.
    for relay in relays:
        try:
            async with asyncio.timeout(1.5):
                conn = await dial(relay)
        except Exception:
            continue
        with closing(requests(root)) as db, db:
            db.execute("INSERT OR REPLACE INTO relay_hints VALUES(?,?)", (peer["peer_id"], relay))
        return conn
    raise OSError("no reachable Iroh relay")


async def send_on_endpoint(ep, peer, raw, root):
    conn = await connect_peer(ep, peer, root)
    try:
        stream = await conn.open_bi()
        await stream.send().write_all(struct.pack("!I", len(raw)) + raw)
        await stream.send().finish()
        if await stream.recv().read_exact(1) != b"K":
            raise OSError("missing transport acknowledgement")
    finally:
        conn.close(0, b"done")


async def pump_requests(ep, root, public, peer):
    tasks = set()
    async def process(request_id, raw, deadline):
        outcome = "failed"
        try:
            env = json.loads(raw)
            verify_envelope(env, public)
            if env["recipient"] != peer["peer_id"] or len(raw) > LIMIT:
                raise ValueError("invalid request")
            async with asyncio.timeout(max(0.01, min(25, deadline - time.time()))):
                await send_on_endpoint(ep, peer, raw, root)
            outcome = "accepted"
        except ValueError:
            outcome = "denied"
        except Exception as exc:
            # Retain only the exception class for local diagnostics, never its contents.
            outcome = "failed_" + type(exc).__name__
        finally:
            with closing(requests(root)) as db, db:
                db.execute("UPDATE requests SET state=?,envelope=x'' WHERE id=? AND state='running'", (outcome, request_id))
    db = requests(root)
    try:
        while True:
            if len(tasks) < 4:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute("""SELECT id,envelope,deadline FROM requests
                        WHERE state='pending' AND deadline>? ORDER BY created LIMIT 1""", (time.time(),)).fetchone()
                    if row:
                        db.execute("UPDATE requests SET state='running' WHERE id=?", (row[0],))
                if row:
                    task = asyncio.create_task(process(*row))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                    continue
            await asyncio.sleep(0.05)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        db.close()


def store(root, raw, public, peer):
    if len(raw) > LIMIT:
        raise ValueError("frame too large")
    env = json.loads(raw)
    verify_envelope(env, peer)
    if env["recipient"] != public["peer_id"]:
        raise ValueError("wrong recipient")
    encoded = canonical(env).decode()
    with closing(inbox(root)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM inbox WHERE expires<=?", (int(time.time()),))
        old = db.execute("SELECT envelope FROM inbox WHERE id=?", (env["id"],)).fetchone()
        if old and old[0] != encoded:
            raise ValueError("conflicting message")
        if not old:
            if db.execute("SELECT count(*) FROM inbox").fetchone()[0] >= 4096:
                raise ValueError("inbox full")
            db.execute("INSERT INTO inbox(id,envelope,expires,revision) VALUES (?,?,?,1)",
                       (env["id"], encoded, env["expires"]))
        else:
            # A retransmission must be visible to the channel so a lost signed ACK can be renewed.
            db.execute("UPDATE inbox SET revision=revision+1 WHERE id=?", (env["id"],))
    return env["id"]


async def endpoint(identity, *, online=True):
    import iroh
    options = {"preset": iroh.preset_n0(), "alpns": [ALPN]}
    if identity is not None:
        options["secret_key"] = identity.seed
    ep = await iroh.Endpoint.bind(iroh.EndpointOptions(**options))
    if identity is not None and str(ep.id()) != identity.public_key_bytes.hex():
        await ep.close()
        raise ValueError("Iroh identity mismatch")
    if online:
        try:
            async with asyncio.timeout(25):
                await ep.online()
        except BaseException:
            await ep.close()
            raise
    return ep


async def handle(connection, root, public, peer):
    try:
        async with asyncio.timeout(15):
            # The sender uses an ephemeral Iroh endpoint. Its identity is established
            # by the pinned Latch signature, not by the transport connection.
            stream = await connection.accept_bi()
            recv, send = stream.recv(), stream.send()
            size = struct.unpack("!I", await recv.read_exact(4))[0]
            if not 0 < size <= LIMIT:
                return
            store(root, await recv.read_exact(size), public, peer)
            await send.write_all(b"K")
            # Closing the connection immediately can discard the queued ACK.
            # Finish the stream and wait for the peer's transport acknowledgement.
            await send.finish()
            await send.stopped()
    except Exception:
        # Untrusted connections never affect the listener or disclose details.
        pass
    finally:
        connection.close(0, b"done")


async def serve(root):
    identity, public, peer = material(root)
    with closing(inbox(root)):
        pass
    with closing(requests(root)):
        pass
    ep = await endpoint(identity)
    tasks = set()
    # The parent owns stdin. EOF terminates the bridge even after a parent crash.
    stop = asyncio.create_task(asyncio.to_thread(sys.stdin.buffer.read, 1))
    async def accept():
        while True:
            incoming = await ep.accept_next()
            if incoming is None:
                return
            try:
                async with asyncio.timeout(10):
                    conn = await (await incoming.accept()).connect()
                if len(tasks) >= 16:
                    conn.close(0, b"busy")
                    continue
                task = asyncio.create_task(handle(conn, root, public, peer))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
            except Exception:
                continue
    listener = asyncio.create_task(accept())
    pump = asyncio.create_task(pump_requests(ep, root, public, peer))
    try:
        await asyncio.wait((stop, listener, pump), return_when=asyncio.FIRST_COMPLETED)
    finally:
        listener.cancel()
        pump.cancel()
        await asyncio.gather(listener, pump, return_exceptions=True)
        for task in tasks:
            task.cancel()
        await ep.close()
        stop.cancel()


async def send(root, raw, address=None):
    import iroh
    identity, public, peer = material(root)
    if len(raw) > LIMIT:
        raise ValueError("frame too large")
    env = json.loads(raw)
    verify_envelope(env, public)
    if env["recipient"] != peer["peer_id"]:
        raise ValueError("wrong recipient")
    # An ephemeral dialer avoids overwriting the listener's advertised address.
    ep = await endpoint(None, online=address is None)
    try:
        async with asyncio.timeout(35):
            addr = address or iroh.EndpointAddr(id=iroh.EndpointId.from_string(peer["signing_key"]),
                                                relay_url=None, addresses=[])
            conn = await ep.connect(addr, ALPN)
            try:
                stream = await conn.open_bi()
                await stream.send().write_all(struct.pack("!I", len(raw)) + raw)
                await stream.send().finish()
                if await stream.recv().read_exact(1) != b"K":
                    raise OSError("missing transport acknowledgement")
            finally:
                conn.close(0, b"done")
    finally:
        await ep.close()


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("serve", "send"):
        raise SystemExit(2)
    try:
        if sys.argv[1] == "serve":
            asyncio.run(serve(sys.argv[2]))
        else:
            # Bound discovery, connection and transfer together before trying a fallback.
            asyncio.run(asyncio.wait_for(send(sys.argv[2], sys.stdin.buffer.read(LIMIT + 1)), timeout=25))
    except ValueError:
        raise SystemExit(2) from None
    except Exception as exc:
        # Do not leak endpoint addresses, ciphertext or local paths.
        print(type(exc).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
