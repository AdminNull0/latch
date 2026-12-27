"""Exercise both CLI versions across independent processes on a private DHT."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from dht_smoke import bootstrap, session
from peer import public_bootstrap

HERE = Path(__file__).resolve().parent


def main():
    assert public_bootstrap("185.157.221.247:25401") == ("185.157.221.247", 25401)
    for invalid in ("localhost:25401", "127.0.0.1:1", "198.18.128.17:25401",
                    "169.254.1.1:80", "10.0.0.1:80", "224.0.0.1:80",
                    "185.157.221.247:0", "185.157.221.247:65536"):
        try:
            public_bootstrap(invalid)
        except ValueError:
            continue
        raise AssertionError("invalid bootstrap accepted")
    nodes = [session() for _ in range(4)]
    try:
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ("dht-mailbox", "torrent-context"):
                a, b = root / (folder + "-a"), root / (folder + "-b")
                script = HERE / folder / "run.py"

                def command(state, *args):
                    return [sys.executable, str(script), "--state", str(state),
                            "--lab-bootstrap", address, *map(str, args)]

                def run(state, *args, text=None, fail=False):
                    proc = subprocess.run(command(state, *args), input=text, text=True, capture_output=True,
                                          timeout=180)
                    if fail:
                        assert proc.returncode != 0
                        return
                    if proc.returncode:
                        raise RuntimeError(proc.stderr)
                    return json.loads(proc.stdout)

                first, second = run(a, "init"), run(b, "init")
                run(a, "pair", "--offer", second["offer_file"], "--expected-peer-id", "0" * 64, fail=True)
                run(a, "pair", "--offer", second["offer_file"], "--expected-peer-id", second["peer_id"])
                run(b, "pair", "--offer", first["offer_file"], "--expected-peer-id", first["peer_id"])
                seed = None
                try:
                    if folder == "dht-mailbox":
                        sent = run(a, "send", text="A private context message")
                        received = run(b, "receive")
                        assert received["text"] == "A private context message"
                    else:
                        source, output = root / "source.bin", root / "received.bin"
                        source.write_bytes(bytes(range(256)) * 512)
                        sent = run(a, "send", "--file", source)
                        seed = subprocess.Popen(command(a, "seed", "--seconds", "600"),
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        line = seed.stdout.readline()
                        if not line:
                            raise RuntimeError("seed failed: " + seed.stderr.read())
                        ready = json.loads(line)
                        assert ready["status"] == "seeding"
                        received = run(b, "receive", "--output", output)
                        assert output.read_bytes() == source.read_bytes()
                    assert received["id"] == sent["id"] and received["receipt"] == "published"
                    assert run(a, "check")["status"] == "delivered"
                    duplicate = run(b, "receive")
                    assert duplicate["status"] == "duplicate"
                    if folder == "dht-mailbox":
                        second = run(a, "send", text="A second private message")
                        received_again = run(b, "receive")
                        assert received_again["id"] == second["id"]
                        assert received_again["text"] == "A second private message"
                        assert run(a, "check")["status"] == "delivered"
                    print(json.dumps({"version": folder, "result": "PASS", "receipt": True,
                                      "duplicate_suppressed": True}), flush=True)
                finally:
                    if seed:
                        seed.terminate()
                        seed.communicate(timeout=10)
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
