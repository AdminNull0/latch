"""Opt-in Docker probe of the actual Latch Iroh bridge using synthetic identities."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from latch.channel import setup, pair
from latch.iroh_bridge import material
from latch.secure_mail import canonical, seal


def main():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "a", Path(tmp) / "b"
        offer = setup(a, "probe-a")
        other = setup(b, "probe-b", offer, offer["descriptor"]["peer_id"])
        pair(a, other, other["descriptor"]["peer_id"])
        identity, _, peer = material(a)
        envelope = seal(identity, peer, peer["peer_id"], "Latch public probe")
        worker = subprocess.Popen([sys.executable, "-m", "latch.iroh_bridge", "serve", str(b)],
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        start = time.monotonic()
        try:
            for _ in range(3):
                if worker.poll() is not None:
                    raise RuntimeError("listener failed: " + worker.stderr.read(200).decode(errors="replace"))
                try:
                    subprocess.run([sys.executable, "-m", "latch.iroh_bridge", "send", str(a)],
                                   input=canonical(envelope), timeout=45, check=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    time.sleep(3)
            else:
                raise RuntimeError("public discovery or delivery failed")
            import sqlite3
            with sqlite3.connect(b / "iroh-inbox.sqlite") as db:
                stored = json.loads(db.execute("SELECT envelope FROM inbox WHERE id=?",
                                               (envelope["id"],)).fetchone()[0])
            if stored != envelope:
                raise RuntimeError("envelope mismatch")
            print(json.dumps({"status": "verified", "seconds": round(time.monotonic() - start, 2)}))
        finally:
            worker.stdin.close()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()


if __name__ == "__main__":
    main()
