"""Verify dialogue transport with operator-supplied test decisions in a private DHT."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

from dht_smoke import bootstrap, session

HERE = Path(__file__).resolve().parent
DECISIONS = {
    1: "Use signed receipts and retry with bounded backoff. How should we handle DHT eviction?",
    2: "Republish only after a missing receipt. Measure the extra writes and delivery rate.",
    3: "Agreed. Compare one retry against three and record time to receipt.",
    4: "Run both cases with a fixed deadline and report failures as well as latency.",
}


def main():
    nodes = [session() for _ in range(4)]
    processes = []
    try:
        for node in nodes:
            node.apply_settings({"dht_block_ratelimit": 1000, "dht_upload_rate_limit": 1000000})
        bootstrap(nodes)
        address = "127.0.0.1:" + str(nodes[0].listen_port())
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            cli = [sys.executable, str(HERE / "chunked-context/run.py")]
            worker = [sys.executable, str(HERE / "chunked-context/model_dialogue.py")]
            sid = str(uuid.uuid4())

            def setup(state, *args):
                p = subprocess.run(cli + ["--state", str(state), *args], capture_output=True, text=True, timeout=30, check=True)
                return json.loads(p.stdout)

            def control(state, op, turn, text=None):
                return subprocess.run(worker + ["--state", str(state), "--session", sid, op, "--turn", str(turn)],
                                      input=text, capture_output=True, text=True, timeout=15, check=True).stdout

            first, second = setup(a, "init"), setup(b, "init")
            setup(a, "pair", "--offer", second["offer_file"], "--expected-peer-id", second["peer_id"])
            setup(b, "pair", "--offer", first["offer_file"], "--expected-peer-id", first["peer_id"])
            for state, role in ((b, "responder"), (a, "initiator")):
                processes.append(subprocess.Popen(worker + ["--state", str(state), "--session", sid, "run", "--role", role,
                                     "--lab-bootstrap", address, "--timeout", "600"], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True))
            deadline = time.monotonic() + 590
            for turn in range(1, 5):
                state = a if turn % 2 else b
                request = state / f"dialogue-{sid}" / f"request-{turn}.json"
                while not request.exists():
                    if time.monotonic() > deadline or any(p.poll() is not None for p in processes):
                        raise RuntimeError("dialogue stopped before decision")
                    time.sleep(0.2)
                context = json.loads(control(state, "read", turn))
                assert len(context["history"]) == turn - 1
                for item in context["history"]:
                    assert item["text"] == DECISIONS[item["turn"]]
                control(state, "reply", turn, DECISIONS[turn])
            for proc in processes:
                out, err = proc.communicate(timeout=60)
                if proc.returncode:
                    raise RuntimeError(out + err)
                events = [json.loads(line) for line in out.splitlines()]
                assert events[-1]["phase"] == "completed"
                assert sum(e["phase"] == "delivered" for e in events) == 2
                assert sum(e["phase"] == "received" for e in events) == 2
            print(json.dumps({"result": "PASS", "turns": 4, "signed_receipts": 4,
                              "decisions": "operator test inputs", "model_inference_tested": False}))
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
                proc.communicate(timeout=10)
        nodes.clear()


if __name__ == "__main__":
    main()
