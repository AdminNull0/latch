"""Two Kubo clients use the public WAN DHT. No direct swarm connection is configured."""
import asyncio
import hashlib
import json
import os
import time

import aiohttp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def report(**fields):
    print(json.dumps({"mode": "ipfs-public", **fields}, sort_keys=True), flush=True)


async def main():
    cipher = AESGCM(os.urandom(32))
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=180)) as client:
        async def call(node, method, **kwargs):
            async with client.post(f"http://{node}:5001/api/v0/{method}", **kwargs) as response:
                response.raise_for_status()
                return await response.read()

        for node in ("a", "b"):
            for _ in range(60):
                try:
                    await call(node, "id")
                    break
                except (aiohttp.ClientError, OSError):
                    await asyncio.sleep(1)
            else:
                raise TimeoutError("client_start")
        for size in (1024, 131072):
            data = (bytes(range(256)) * ((size + 255) // 256))[:size]
            nonce = os.urandom(12)
            sealed = nonce + cipher.encrypt(nonce, data, b"latch-ipfs-probe")
            form = aiohttp.FormData()
            form.add_field("file", sealed, filename="probe.bin", content_type="application/octet-stream")
            start = time.perf_counter()
            result = await call("a", "add", params={"pin": "true", "cid-version": "1"}, data=form)
            cid = json.loads(result.splitlines()[-1])["Hash"]
            report(phase="added", bytes=size)
            await call("a", "routing/provide", params={"arg": cid})
            report(phase="provided", bytes=size)
            received = await call("b", "cat", params={"arg": cid})
            decoded = cipher.decrypt(received[:12], received[12:], b"latch-ipfs-probe")
            if decoded != data:
                raise ValueError("digest_mismatch")
            report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4),
                   sha256=hashlib.sha256(decoded).hexdigest())


async def bounded():
    async with asyncio.timeout(240):
        await main()


try:
    asyncio.run(bounded())
except Exception as exc:
    report(status="failed", error=type(exc).__name__, detail=str(exc)[:160])
    raise SystemExit(1)
