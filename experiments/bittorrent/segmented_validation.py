"""Check local rejection paths without joining a DHT."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from peer import canonical, initialize, write_new

HERE = Path(__file__).resolve().parent


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        local, remote = root / "local", root / "remote"
        initialize(local, "chunks")
        offer = initialize(remote, "chunks")
        write_new(local / "peer.json", canonical({"offer": offer, "expected": offer["descriptor"]["peer_id"]}))
        source = root / "input"
        for data, expected in ((b"", "logical size exceeds policy"), (b"ab", "logical size exceeds policy")):
            source.write_bytes(data)
            command = [sys.executable, str(HERE / "segmented-context/run.py"), "--state", str(local),
                       "--session", str(uuid.uuid4()), "--max-bytes", "1", "--lab-bootstrap", "invalid",
                       "send", "--file", str(source)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=15)
            assert proc.returncode == 1, proc.stdout
            event = json.loads(proc.stdout.splitlines()[-1])
            assert event["stage"] == "preflight" and event["detail"] == expected, event
        print(json.dumps({"result": "PASS", "empty_rejected": True, "oversize_rejected": True,
                          "rejected_before_network": True}))


if __name__ == "__main__":
    main()
