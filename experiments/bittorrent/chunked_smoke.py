"""Exercise chunk publication, recovery and receipts on an isolated DHT."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from dht_smoke import bootstrap, session
from chunked import MAX_BYTES, bundle, decrypt_chunks, index_hashes

HERE = Path(__file__).resolve().parent


def main():
    manifest, items = bundle(bytes(range(256)) * (MAX_BYTES // 256))
    groups = index_hashes(items[manifest["root"]])
    leaves = [leaf for group in groups for leaf in index_hashes(items[group])]
    assert decrypt_chunks(manifest, leaves, items) == bytes(range(256)) * (MAX_BYTES // 256)
    broken = dict(manifest, sha256="0" * 64)
    try:
        decrypt_chunks(broken, leaves, items)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered ciphertext accepted")
    nodes = [session() for _ in range(4)]
    try:
        # All private test nodes share loopback. Avoid treating them as one
        # abusive public source under libtorrent's per-IP DHT rate limit.
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000})
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root / "a", root / "b"

            def run(state, *args):
                env = os.environ.copy()
                env.pop("PYTHONPATH", None)
                proc = subprocess.run([sys.executable, str(HERE / "chunked-context/run.py"),
                    "--state", str(state), "--lab-bootstrap", address, *map(str, args)],
                    capture_output=True, text=True, timeout=600, env=env, cwd=tmp)
                if proc.returncode:
                    raise RuntimeError(proc.stderr)
                return json.loads(proc.stdout)

            first, second = run(a, "init"), run(b, "init")
            run(a, "pair", "--offer", second["offer_file"], "--expected-peer-id", second["peer_id"])
            run(b, "pair", "--offer", first["offer_file"], "--expected-peer-id", first["peer_id"])
            source, output = root / "source.bin", root / "output.bin"
            source.write_bytes(bytes(range(256)) * 64)
            sent = run(a, "send", "--file", source)
            assert run(a, "refresh")["items"] == sent["items"]
            received = run(b, "receive", "--output", output)
            assert sent["id"] == received["id"] and received["receipt"] == "published"
            assert output.read_bytes() == source.read_bytes()
            assert run(a, "check")["status"] == "delivered"
            assert run(b, "receive", "--output", output)["status"] == "duplicate"
            source.write_bytes(bytes(range(256)) * 16)
            second = run(a, "send", "--file", source)
            assert second["generation"] == sent["generation"] + 1
            output2 = root / "output2.bin"
            received2 = run(b, "receive", "--output", output2)
            assert received2["id"] == second["id"] and output2.read_bytes() == source.read_bytes()
            assert run(a, "check")["status"] == "delivered"
            print(json.dumps({"version": "chunked-context", "result": "PASS", "bytes": source.stat().st_size,
                              "items": second["items"], "receipt": True, "sequential_slots": True,
                              "tamper_rejected": True}))
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
