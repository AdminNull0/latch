"""SimpleX CLI client probe, using only the project's preconfigured public relays."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import websockets


def report(**fields):
    print(json.dumps({"mode": "simplex-public", **fields}, sort_keys=True), flush=True)


class Chat:
    def __init__(self, ws):
        self.ws = ws
        self.pending = {}
        self.events = asyncio.Queue(maxsize=1024)
        self.reader = asyncio.create_task(self.read())

    async def read(self):
        async for raw in self.ws:
            msg = json.loads(raw)
            key = msg.get("corrId")
            if key in self.pending:
                self.pending.pop(key).set_result(msg.get("resp", {}))
            else:
                await self.events.put(msg.get("resp", {}))

    async def cmd(self, command):
        key = secrets.token_hex(8)
        future = asyncio.get_running_loop().create_future()
        self.pending[key] = future
        await self.ws.send(json.dumps({"corrId": key, "cmd": command}))
        response = await asyncio.wait_for(future, 30)
        if response.get("type") == "chatCmdError":
            error = response.get("chatError", {})
            tags = [str(error.get("type", "unknown"))]
            for item in error.values():
                if isinstance(item, dict) and isinstance(item.get("type"), str):
                    tags.append(item["type"])
            raise RuntimeError("simplex_command_rejected:" + ",".join(tags)[:80])
        return response

    async def event(self, predicate):
        async with asyncio.timeout(90):
            while True:
                event = await self.events.get()
                if predicate(event):
                    return event


async def main():
    root = Path("/tmp/simplex-probe")
    root.mkdir(mode=0o700)
    processes = []
    connections = []
    try:
        for i in range(2):
            process = subprocess.Popen(["simplex-chat", "-d", str(root / f"peer{i}"), "-p", str(15225+i),
                                        "--user-display-name", f"LatchProbe{i}"],
                                       stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(process)
        for i in range(2):
            for _ in range(30):
                if processes[i].poll() is not None:
                    raise RuntimeError("simplex_cli_exited")
                try:
                    ws = await websockets.connect(f"ws://127.0.0.1:{15225+i}", max_size=2**20)
                    connections.append(ws)
                    break
                except OSError:
                    await asyncio.sleep(1)
            else:
                raise TimeoutError("simplex_start")
        a, b = [Chat(ws) for ws in connections]
        users = []
        for chat, name in ((a, "LatchProbeA"), (b, "LatchProbeB")):
            response = await chat.cmd("/user")
            if response.get("type") != "activeUser":
                response = await chat.cmd('/_create user ' + json.dumps({"profile": {"displayName": name}}))
            users.append(response["user"]["userId"])
        invitation = await a.cmd(f"/_connect {users[0]}")
        def find_link(value):
            if isinstance(value, str) and value.startswith(("simplex:/", "https://simplex.chat/")):
                return value
            if isinstance(value, dict):
                for child in value.values():
                    found = find_link(child)
                    if found:
                        return found
            return None
        link = find_link(invitation["connLinkInvitation"])
        if not link:
            raise ValueError("invitation_link_missing")
        await b.cmd(f"/_connect {users[1]} {link}")
        ae, be = await asyncio.gather(a.event(lambda e: e.get("type") == "contactConnected"),
                                      b.event(lambda e: e.get("type") == "contactConnected"))
        aid, bid = ae["contact"]["contactId"], be["contact"]["contactId"]
        report(phase="connected")
        sizes = [int(value) for value in sys.argv[1:]] or [1, 1024, 4096, 8192, 16384]
        if any(size < 1 or size > 16384 for size in sizes):
            raise ValueError("invalid_size")
        for size in sizes:
            text = "x" * size
            start = time.perf_counter()
            content = json.dumps([{"msgContent": {"type": "text", "text": text}}])
            await a.cmd(f"/_send @{aid} json {content}")
            await b.event(lambda e: e.get("type") == "newChatItems" and text in json.dumps(e))
            digest = hashlib.sha256(text.encode()).hexdigest()
            ack = json.dumps([{"msgContent": {"type": "text", "text": digest}}])
            await b.cmd(f"/_send @{bid} json {ack}")
            await a.event(lambda e: e.get("type") == "newChatItems" and digest in json.dumps(e))
            report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4), sha256=digest)
    finally:
        for ws in connections:
            await ws.close()
        for process in processes:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


try:
    asyncio.run(main())
except Exception as exc:
    report(status="failed", error=type(exc).__name__, detail=str(exc)[:100])
    raise SystemExit(1)
