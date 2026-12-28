"""Measure real isolated DHT transfers and recovery. Run in Docker with no network."""
import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

from chunked import fetch_items
from dht_smoke import bootstrap, session
from peer import make_session

HERE = Path(__file__).resolve().parent


def main():
    nodes = [session() for _ in range(4)]
    try:
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000})
        del node
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender, receiver = root / "sender", root / "receiver"
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)

            def command(state, *args):
                return [sys.executable, str(HERE / "chunked-context/run.py"), "--state", str(state),
                        "--lab-bootstrap", address, *map(str, args)]

            def run(state, *args):
                start = time.monotonic()
                proc = subprocess.run(command(state, *args), capture_output=True, text=True,
                                      env=env, cwd=tmp, timeout=600)
                if proc.returncode:
                    raise RuntimeError(proc.stderr)
                return json.loads(proc.stdout), round(time.monotonic() - start, 3)

            first, _ = run(sender, "init")
            second, _ = run(receiver, "init")
            run(sender, "pair", "--offer", second["offer_file"], "--expected-peer-id", second["peer_id"])
            run(receiver, "pair", "--offer", first["offer_file"], "--expected-peer-id", first["peer_id"])

            for size in (1024, 16384, 65536):
                source, output = root / f"source-{size}", root / f"output-{size}"
                data = os.urandom(size)
                source.write_bytes(data)
                interrupted = size == 65536
                if interrupted:
                    proc = subprocess.Popen(command(sender, "send", "--file", source),
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            env=env, cwd=tmp, text=True)
                    deadline = time.monotonic() + 60
                    pending_id = None
                    while time.monotonic() < deadline and proc.poll() is None:
                        try:
                            with sqlite3.connect(f"file:{sender}/journal.sqlite?mode=ro", uri=True,
                                                 timeout=0.1) as db:
                                row = db.execute("SELECT id,artifact FROM outbound WHERE state='pending'").fetchone()
                            if row:
                                checkpoint = sender / "chunks" / row[1] / "published.json"
                                if checkpoint.exists() and len(json.loads(checkpoint.read_text())) >= 2:
                                    pending_id = row[0]
                                    break
                        except sqlite3.Error:
                            pass
                        time.sleep(0.02)
                    if proc.poll() is None:
                        proc.terminate()
                    _, stderr = proc.communicate(timeout=10)
                    if not pending_id:
                        raise RuntimeError("could not interrupt after queue commit: " + stderr)
                    sent, send_seconds = run(sender, "retry")
                    assert sent["id"] == pending_id
                    # Two storage nodes remain. The sender process has exited.
                    del nodes[2:]
                    gc.collect()
                else:
                    sent, send_seconds = run(sender, "send", "--file", source)
                received, receive_seconds = run(receiver, "receive", "--output", output)
                assert received["id"] == sent["id"] and received["receipt"] == "published"
                assert output.read_bytes() == data
                checked, check_seconds = run(sender, "check")
                assert checked["status"] == "delivered"
                print(json.dumps({"bytes": size, "items": sent["items"], "send_seconds": send_seconds,
                                  "receive_seconds": receive_seconds, "check_seconds": check_seconds,
                                  "sha256": hashlib.sha256(data).hexdigest(), "receipt": "verified",
                                  "interrupted_and_retried": interrupted,
                                  "storage_nodes_remaining": len(nodes)}), flush=True)

            ses = make_session(address)
            try:
                fetch_items(ses, [os.urandom(20).hex()], timeout=2, attempts=1)
            except ValueError as exc:
                assert str(exc) == "DHT chunks unavailable"
                print(json.dumps({"missing_chunk": "rejected", "result": "PASS"}), flush=True)
            else:
                raise AssertionError("missing chunk accepted")
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
