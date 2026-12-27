"""Concurrent real ntfy mesh, with Node/Python restarts and a TCP outage."""
import argparse
import base64
import concurrent.futures
import json
import pathlib
import secrets
import sqlite3
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor
from latch.task_runtime import TaskRuntime, TaskStore
from latch.trust import TrustStore
from task_runtime_smoke import start_proxy, stop_proxy

ROOT = pathlib.Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:8081"


class NodePeer:
    def __init__(self, config):
        self.config = config
        self.proc = subprocess.Popen(["node", str(ROOT / "scripts/node_runtime_peer.mjs")],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1)
        self.call("init", **config)

    def call(self, command, **data):
        self.proc.stdin.write(json.dumps({"command": command, **data}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("Node peer stopped")
        response = json.loads(line)
        if not response["ok"]:
            raise RuntimeError("Node peer operation failed: " + response["error"])
        return response["result"]

    def close(self, crash=False):
        if crash:
            self.proc.kill()
        else:
            self.proc.stdin.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        if not self.proc.stdin.closed:
            self.proc.stdin.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--rounds", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.seconds <= 3600 or not 0 <= args.rounds <= 10000 or not (args.seconds or args.rounds):
        raise ValueError("invalid duration")
    direct = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    for _ in range(50):
        try:
            with direct.opener.open(direct.origin + "/v1/health", timeout=2):
                break
        except OSError:
            time.sleep(0.2)
    else:
        raise RuntimeError("ntfy unavailable")
    ids = [Identity.generate() for _ in range(5)]
    boxes = [X25519PrivateKey.generate() for _ in ids]
    descs = [descriptor(i, k) for i, k in zip(ids, boxes)]
    peers = {d["peer_id"]: d for d in descs}
    grants = {p: ["tool.double"] for p in peers}
    transport = NtfyTransport(ORIGIN, allow_local_http=True)
    def double(conn, data):
        if set(data) != {"n"} or type(data["n"]) is not int or abs(data["n"]) > 1000:
            raise ValueError("invalid test input")
        return {"value": data["n"] * 2}
    rounds = tasks = restarts = 0
    with tempfile.TemporaryDirectory() as tmp:
        paths = [str(pathlib.Path(tmp) / (str(i) + ".sqlite")) for i in range(5)]
        topic = "latch-mesh-" + secrets.token_hex(16)
        nodes = []
        def configs():
            result = []
            for i in range(1, 5):
                raw = boxes[i].private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())
                result.append({"seed": ids[i].seed.hex(), "box": base64.b64encode(raw).decode(),
                               "path": paths[i], "topic": topic, "origin": ORIGIN,
                               "trusted": peers, "grants": grants, "useTrust": True})
            return result
        def python_peer():
            store = TaskStore(paths[0], ids[0].peer_id)
            trust = TrustStore(store)
            for peer, desc in peers.items():
                trust.approve(desc, peer)
            return TaskRuntime(store, transport, topic, ids[0], boxes[0],
                               trust, grants, {"tool.double": double}, retry_seconds=1)
        proxy = None
        try:
            nodes = [NodePeer(c) for c in configs()]
            py = python_peer()
            start = time.monotonic()
            while rounds < args.rounds if args.rounds else time.monotonic() - start < args.seconds:
                if rounds:
                    topic = "latch-mesh-" + secrets.token_hex(16)
                    for node in nodes:
                        node.close()
                    nodes = [NodePeer(c) for c in configs()]
                    py = python_peer()
                expected = []
                for i in range(5):
                    target = ids[(i + 1) % 5].peer_id
                    n = (rounds + i) % 500
                    tid = (py.submit(target, "tool.double", {"n": n}) if i == 0
                           else nodes[i - 1].call("submit", peer=target, n=n))
                    expected.append((i, tid, n * 2))
                if not rounds:
                    assert py.dispatch()["retry"] == 1
                    assert nodes[0].call("dispatch")["retry"] == 1
                    nodes[0].close(crash=True)
                    nodes[0] = NodePeer(configs()[0])
                    restarts += 1
                    py = python_peer()
                    with sqlite3.connect(paths[0]) as conn:
                        conn.execute("UPDATE latch_task_wire SET next_at=0 WHERE state='pending'")
                    nodes[0].call("due")
                    proxy = start_proxy()
                for _ in range(20):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                        futures = [pool.submit(py.tick)] + [pool.submit(n.call, "tick") for n in nodes]
                        for f in futures:
                            f.result(timeout=30)
                    states = [py.store.deliveries()] + [n.call("deliveries") for n in nodes]
                    if all(d["state"] in ("done", "sent") for group in states for d in group):
                        break
                else:
                    raise AssertionError("mesh did not converge")
                for i, tid, value in expected:
                    status = py.store.status(tid, ids[0], boxes[0]) if i == 0 else nodes[i - 1].call("status", id=tid)
                    assert status["state"] == "completed" and status["result"]["result"] == {"value": value}
                tasks += len(expected)
                rounds += 1
        finally:
            for node in nodes:
                node.close()
            if proxy:
                stop_proxy(*proxy)
    print(json.dumps({"rounds": rounds, "tasks": tasks, "agents": 5, "node_restarts_after_crash": restarts,
                      "elapsed_seconds": round(time.monotonic() - start, 2), "all_receipts_done": True}))


if __name__ == "__main__":
    main()
