"""Synchronize synthetic files through Syncthing's public discovery/relay pool."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import time

import aiohttp


def report(**fields):
    print(json.dumps({"mode": "syncthing-public", **fields}, sort_keys=True), flush=True)


async def main():
    headers = {"X-API-Key": os.environ["ST_KEY"], "Host": "localhost:8384"}
    async with aiohttp.ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as client:
        async def call(node, method, path, body=None):
            async with client.request(method, f"http://{node}:8384/rest/{path}", json=body) as response:
                response.raise_for_status()
                text = await response.text()
                return json.loads(text) if text else None

        ids = {}
        for node in ("a", "b"):
            for _ in range(60):
                try:
                    ids[node] = (await call(node, "GET", "system/status"))["myID"]
                    break
                except (aiohttp.ClientError, OSError):
                    await asyncio.sleep(1)
            else:
                raise TimeoutError("startup")
        for node, other in (("a", "b"), ("b", "a")):
            await call(node, "PATCH", "config/options", {"localAnnounceEnabled": False, "natEnabled": False})
            device = await call(node, "GET", "config/defaults/device")
            device.update(deviceID=ids[other], name=other, addresses=["dynamic"])
            await call(node, "PUT", "config/devices/" + ids[other], device)
            folder = await call(node, "GET", "config/defaults/folder")
            folder.update(id="latch-probe", label="probe", path="/sync",
                          type="sendonly" if node == "a" else "receiveonly",
                          devices=[{"deviceID": ids[node]}, {"deviceID": ids[other]}],
                          fsWatcherDelayS=1, rescanIntervalS=5)
            await call(node, "PUT", "config/folders/latch-probe", folder)
        for size in (1024, 131072, 1048576):
            data = (bytes(range(256)) * ((size + 255) // 256))[:size]
            start = time.perf_counter()
            name = f"probe-{size}.bin"
            Path("/a", name).write_bytes(data)
            await call("a", "POST", "db/scan?folder=latch-probe")
            target = Path("/b", name)
            while not target.exists() or target.stat().st_size != size:
                if time.perf_counter() - start > 120:
                    raise TimeoutError("sync")
                await asyncio.sleep(1)
            if target.read_bytes() != data:
                raise ValueError("digest_mismatch")
            connections = await call("a", "GET", "system/connections")
            kind = connections.get("connections", {}).get(ids["b"], {}).get("type", "unknown")
            report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4),
                   connection_type=kind, sha256=hashlib.sha256(data).hexdigest())


try:
    asyncio.run(main())
except Exception as exc:
    report(status="failed", error=type(exc).__name__, detail=str(exc)[:120])
    raise SystemExit(1)
