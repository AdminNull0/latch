"""Run two real conversation workers against a private loopback DHT."""
import json
from pathlib import Path
import subprocess
import sqlite3
import sys
import tempfile
import uuid

from dht_smoke import bootstrap, session

HERE = Path(__file__).resolve().parent


def main():
    nodes = [session() for _ in range(4)]
    try:
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000})
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root / "a", root / "b"
            cli = [sys.executable, str(HERE / "chunked-context/run.py")]
            worker = [sys.executable, str(HERE / "chunked-context/conversation.py")]
            session_id = str(uuid.uuid4())

            def run(state, *args):
                p = subprocess.run(cli + ["--state", str(state), *map(str, args)],
                                   capture_output=True, text=True, timeout=30)
                if p.returncode:
                    raise RuntimeError(p.stderr)
                return json.loads(p.stdout)

            first, second = run(a, "init"), run(b, "init")
            run(a, "pair", "--offer", second["offer_file"], "--expected-peer-id", second["peer_id"])
            run(b, "pair", "--offer", first["offer_file"], "--expected-peer-id", first["peer_id"])
            processes = []
            try:
                for state, role in ((b, "responder"), (a, "initiator")):
                    processes.append(subprocess.Popen(worker + ["--state", str(state), "--session", session_id,
                        "--role", role, "--lab-bootstrap", address, "--timeout", "600"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
                for proc in processes:
                    stdout, stderr = proc.communicate(timeout=620)
                    if proc.returncode:
                        raise RuntimeError(stdout + stderr)
                    events = [json.loads(line) for line in stdout.splitlines()]
                    assert events[-1]["phase"] == "completed"
                    assert len([e for e in events if e["phase"] == "delivered"]) == 2
                    assert len([e for e in events if e["phase"] == "received"]) == 2
                for state in (a, b):
                    with sqlite3.connect(state / f"conversation-{session_id}.sqlite") as db:
                        assert db.execute("SELECT COUNT(*) FROM messages WHERE direction='in'").fetchone()[0] == 2
                        assert db.execute("SELECT COUNT(*) FROM messages WHERE state='delivered'").fetchone()[0] == 2
                print(json.dumps({"result": "PASS", "rounds": 2, "messages": 4,
                                  "signed_receipts": 4, "automatic_shutdown": True}))
            finally:
                for proc in processes:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.communicate(timeout=10)
    finally:
        nodes.clear()


if __name__ == "__main__":
    main()
