"""Bounded Iroh adapter. Only verified envelopes from the pinned peer enter the inbox."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import struct
import sys
import time

from .identity import Identity
from .secure_mail import (_box_key, _private_database, canonical, descriptor,
                          verify_descriptor, verify_envelope)

ALPN = b"latch-mail/1"
LIMIT = 4096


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
    except Exception:
        # Untrusted connections never affect the listener or disclose details.
        pass
    finally:
        connection.close(0, b"done")


async def serve(root):
    identity, public, peer = material(root)
    with closing(inbox(root)):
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
    try:
        await asyncio.wait((stop, listener), return_when=asyncio.FIRST_COMPLETED)
    finally:
        listener.cancel()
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
            asyncio.run(send(sys.argv[2], sys.stdin.buffer.read(LIMIT + 1)))
    except Exception as exc:
        # Do not leak endpoint addresses, ciphertext or local paths.
        print(type(exc).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
