"""Opt-in Docker probe of the actual Latch Iroh bridge using synthetic identities."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from latch.channel import setup, pair
from latch.iroh_bridge import material, request_send
from latch.secure_mail import canonical, seal


def main():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "a", Path(tmp) / "b"
        offer = setup(a, "probe-a")
        other = setup(b, "probe-b", offer, offer["descriptor"]["peer_id"])
        pair(a, other, other["descriptor"]["peer_id"])
        identity, _, peer = material(a)
        envelope = seal(identity, peer, peer["peer_id"], "Latch public probe")
        workers = [subprocess.Popen([sys.executable, "-m", "latch.iroh_bridge", "serve", str(root)],
                                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                   for root in (a, b)]
        start = time.monotonic()
        try:
            for _ in range(3):
                for worker in workers:
                    if worker.poll() is not None:
                        raise RuntimeError("listener failed: " + worker.stderr.read(200).decode(errors="replace"))
                try:
                    request_send(a, canonical(envelope))
                    break
                except OSError:
                    time.sleep(3)
            else:
                import sqlite3
                with sqlite3.connect(a / "iroh-requests.sqlite") as db:
                    states = db.execute("SELECT state,count(*) FROM requests GROUP BY state").fetchall()
                raise RuntimeError("public delivery failed: " + str(states))
            import sqlite3
            with sqlite3.connect(b / "iroh-inbox.sqlite") as db:
                stored = json.loads(db.execute("SELECT envelope FROM inbox WHERE id=?",
                                               (envelope["id"],)).fetchone()[0])
            if stored != envelope:
                raise RuntimeError("envelope mismatch")
            print(json.dumps({"status": "verified", "seconds": round(time.monotonic() - start, 2)}))
        finally:
            for worker in workers:
                worker.stdin.close()
                try:
                    worker.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait()


if __name__ == "__main__":
    main()
