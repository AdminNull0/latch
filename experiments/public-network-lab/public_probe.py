"""Small, bounded probes of existing public services. No local servers or accounts."""
import asyncio
import hashlib
import json
import os
import secrets
import sys
import time


def report(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


async def ntfy():
    import aiohttp
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import base64

    topic = "latch-probe-" + secrets.token_hex(24)
    key = AESGCM(os.urandom(32))
    base = "https://ntfy.sh/" + topic
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout) as client:
        for size in (1, 1024, 2048):
            data = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
            nonce = os.urandom(12)
            body = base64.b64encode(nonce + key.encrypt(nonce, data, b"latch-probe"))
            start = time.perf_counter()
            async with client.post(base, data=body) as response:
                response.raise_for_status()
                event = await response.json()
            found = False
            for _ in range(10):
                async with client.get(base + "/json?poll=1&since=all") as response:
                    response.raise_for_status()
                    lines = (await response.text()).splitlines()
                for line in lines:
                    item = json.loads(line)
                    if item.get("id") == event["id"] and item.get("event") == "message":
                        sealed = base64.b64decode(item["message"], validate=True)
                        if key.decrypt(sealed[:12], sealed[12:], b"latch-probe") != data:
                            raise ValueError("digest_mismatch")
                        found = True
                        break
                if found:
                    break
                await asyncio.sleep(1)
            if not found:
                raise TimeoutError("event_not_found")
            report(mode="ntfy-public", bytes=size, seconds=round(time.perf_counter()-start, 4),
                   sha256=hashlib.sha256(data).hexdigest(), status="verified")


def wormhole_probe():
    import wormhole
    from wormhole.cli import public_relay
    from twisted.internet import defer, task

    @defer.inlineCallbacks
    def run(reactor):
        a = wormhole.create("latch-transport-probe/1", public_relay.MAILBOX_RELAY, reactor)
        b = wormhole.create("latch-transport-probe/1", public_relay.MAILBOX_RELAY, reactor)
        try:
            start = time.perf_counter()
            a.allocate_code(4)
            code = yield a.get_code().addTimeout(90, reactor)
            b.set_code(code)
            av, bv = yield defer.gatherResults([a.get_verifier(), b.get_verifier()]).addTimeout(90, reactor)
            if av != bv:
                raise ValueError("verifier_mismatch")
            report(mode="wormhole-public", phase="connected", seconds=round(time.perf_counter()-start, 4))
            for size in (1, 1024, 16384):
                data = (bytes(range(256)) * ((size + 255) // 256))[:size]
                start = time.perf_counter()
                a.send_message(data)
                received = yield b.get_message().addTimeout(90, reactor)
                if received != data:
                    raise ValueError("payload_mismatch")
                b.send_message(hashlib.sha256(received).digest())
                ack = yield a.get_message().addTimeout(90, reactor)
                if ack != hashlib.sha256(data).digest():
                    raise ValueError("digest_mismatch")
                report(mode="wormhole-public", bytes=size, seconds=round(time.perf_counter()-start, 4),
                       sha256=hashlib.sha256(data).hexdigest(), status="verified")
        finally:
            yield defer.DeferredList([a.close(), b.close()], consumeErrors=True)

    task.react(run)


if __name__ == "__main__":
    try:
        if sys.argv[1] == "ntfy":
            asyncio.run(ntfy())
        elif sys.argv[1] == "wormhole":
            wormhole_probe()
        else:
            raise ValueError("unknown_probe")
    except Exception as exc:
        report(mode=sys.argv[1], status="failed", error=type(exc).__name__, detail=str(exc)[:200])
        sys.exit(1)
