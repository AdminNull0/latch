"""Exercise segmented transfers and resume on an isolated real libtorrent DHT."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

from dht_smoke import bootstrap, session
from peer import canonical, initialize, write_new

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes-kib", type=int, nargs="+", default=[128, 256, 512, 1024])
    parser.add_argument("--storage-items", type=int, default=20000)
    parser.add_argument("--worker-restarts", type=int, default=0)
    args = parser.parse_args()
    if any(size not in (128, 256, 512, 1024) for size in args.sizes_kib):
        parser.error("sizes must be 128, 256, 512 or 1024 KiB")
    if not 100 <= args.storage_items <= 20000:
        parser.error("storage items must be between 100 and 20000")
    if not 0 <= args.worker_restarts <= 2:
        parser.error("worker restarts must be between 0 and 2")
    nodes = [session() for _ in range(4)]
    workers = []
    try:
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000,
                                 "dht_max_dht_items": args.storage_items})
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            states = [root / "a", root / "b"]
            offers = [initialize(p, "chunks") for p in states]
            for i, state in enumerate(states):
                other = offers[1 - i]
                write_new(state / "peer.json", canonical({"offer": other, "expected": other["descriptor"]["peer_id"]}))

            for size in (n * 1024 for n in args.sizes_kib):
                sid = str(uuid.uuid4())
                source, output = root / f"source-{size}", root / f"output-{size}"
                source.write_bytes(os.urandom(size))
                digest = hashlib.sha256(source.read_bytes()).hexdigest()
                start = time.monotonic()
                resume = size == 256 * 1024
                phases = [True, False] if resume else [False]
                restarts = [0, 0]
                for pause in phases:
                    workers = []
                    commands = []
                    for i, role in ((1, "receive"), (0, "send")):
                        command = [sys.executable, str(HERE / "segmented-context/run.py"), "--state", str(states[i]),
                                   "--session", sid, "--lab-bootstrap", address, "--timeout", "1800"]
                        if pause:
                            command += ["--stop-after", "1"]
                        command += [role, "--file" if role == "send" else "--output",
                                    str(source if role == "send" else output)]
                        commands.append(command)
                        workers.append(subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
                    deadline = time.monotonic() + 1800
                    while any(p.poll() is None for p in workers):
                        for i, worker in enumerate(workers):
                            if (not pause and worker.poll() == 1 and restarts[i] < args.worker_restarts):
                                out, err = worker.communicate()
                                state = states[1 if i == 0 else 0] / "segmented" / sid
                                if (state / "active.lock").exists():
                                    raise RuntimeError("failed worker left a lock")
                                restarts[i] += 1
                                workers[i] = subprocess.Popen(commands[i], stdout=subprocess.PIPE,
                                                               stderr=subprocess.PIPE, text=True)
                        if any(p.poll() not in (None, 0) for p in workers) or time.monotonic() >= deadline:
                            details = []
                            for worker in workers:
                                if worker.poll() is None:
                                    worker.terminate()
                                out, err = worker.communicate(timeout=10)
                                details.append(out + err)
                            raise RuntimeError("worker failed or timed out: " + repr(details))
                        time.sleep(0.2)
                    events = []
                    for worker in workers:
                        out, err = worker.communicate()
                        if worker.returncode:
                            raise RuntimeError(out + err)
                        records = [json.loads(line) for line in out.splitlines()]
                        assert records[-1]["phase"] == ("paused" if pause else "completed"), records
                        events.append(records[-1])
                    workers = []
                assert output.stat().st_size == size and hashlib.sha256(output.read_bytes()).hexdigest() == digest
                print(json.dumps({"result": "PASS", "bytes": size, "parts": (size + 65535) // 65536,
                                  "dht_storage_items_per_node": args.storage_items,
                                  "seconds": round(time.monotonic() - start, 3), "sha256": digest,
                                  "resumed": resume, "sender_republications": events[1]["republications"],
                                  "worker_restarts": {"receiver": restarts[0], "sender": restarts[1]},
                                  "sender_peak_rss_kib": events[1]["peak_rss_kib"]}), flush=True)
    finally:
        for worker in workers:
            if worker.poll() is None:
                worker.terminate()
                worker.communicate(timeout=10)
        nodes.clear()


if __name__ == "__main__":
    main()
