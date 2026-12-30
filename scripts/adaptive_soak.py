"""Exercise real Iroh and loopback ntfy under bounded Docker fault scenarios."""
import argparse
from contextlib import closing
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

from latch.adaptive import AdaptiveTransport
from latch.channel import Channel, pair, setup
from latch.ntfy_transport import NtfyTransport

ORIGIN = "http://127.0.0.1:8080"
PHASES = ("baseline", "primary_down", "fallback_down", "both_down", "recovery")


def worker(root):
    transport = AdaptiveTransport(root)
    transport.ntfy = NtfyTransport(ORIGIN, allow_local_http=True)
    Channel(root, transport).run(interval=1)


def wait_ntfy(process):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("ntfy exited")
        try:
            with opener.open(ORIGIN + "/v1/health", timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("ntfy did not start")


def bridge_children(process):
    # Only signal direct children launched by our own worker processes.
    path = Path(f"/proc/{process.pid}/task/{process.pid}/children")
    try:
        children = [int(value) for value in path.read_text().split()]
    except FileNotFoundError:
        return []
    result = []
    for pid in children:
        try:
            if b"latch.iroh_bridge" in Path(f"/proc/{pid}/cmdline").read_bytes():
                result.append(pid)
        except FileNotFoundError:
            pass
    return result


def signal_bridges(workers, sig):
    count = 0
    for process in workers:
        for pid in bridge_children(process):
            try:
                os.kill(pid, sig)
                count += 1
            except ProcessLookupError:
                pass
    return count


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, max(0, math.ceil(len(ordered) * q) - 1))], 2)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "worker":
        worker(sys.argv[2])
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--phase-seconds", type=int, default=60)
    parser.add_argument("--interval", type=int, default=20)
    parser.add_argument("--drain-seconds", type=int, default=240)
    parser.add_argument("--require-iroh", action="store_true",
                        help="Fail unless a real Iroh send is accepted")
    args = parser.parse_args()
    if not (1 <= args.rounds <= 6 and 10 <= args.phase_seconds <= 300
            and 5 <= args.interval <= args.phase_seconds and 30 <= args.drain_seconds <= 600):
        parser.error("invalid duration or load")
    if not sys.platform.startswith("linux"):
        parser.error("run this test in the Docker image")

    with tempfile.TemporaryDirectory(prefix="latch-soak-") as directory:
        base = Path(directory)
        roots = [base / "a", base / "b"]
        first = setup(roots[0], "Soak A")
        second = setup(roots[1], "Soak B", first, first["descriptor"]["peer_id"])
        pair(roots[0], second, second["descriptor"]["peer_id"])
        for root in roots:
            (root / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh", "ntfy"]}))
        channels = [Channel(root) for root in roots]
        workers = []
        ntfy = None
        records = {}
        duplicate_deliveries = 0
        phase_actions = []

        def launch_ntfy():
            p = subprocess.Popen(["ntfy", "serve", "--listen-http", "127.0.0.1:8080",
                "--cache-file", str(base / "ntfy.sqlite"), "--visitor-request-limit-burst", "100000",
                "--visitor-message-daily-limit", "100000", "--visitor-topic-creation-limit-burst", "0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_ntfy(p)
            return p

        def launch_worker(root):
            return subprocess.Popen([sys.executable, __file__, "worker", str(root)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def collect():
            nonlocal duplicate_deliveries
            for index, channel in enumerate(channels):
                for message in channel.inbox():
                    mid = message["id"]
                    if mid not in records or records[mid]["sender"] == index:
                        raise RuntimeError("unexpected inbox message")
                    record = records[mid]
                    if message.get("value", {}).get("body", {}).get("text") != record["text"]:
                        raise RuntimeError("unexpected message content")
                    if record["received"] is not None:
                        duplicate_deliveries += 1
                    record["received"] = time.monotonic()
                with closing(channel.connect()) as db:
                    for mid, record in records.items():
                        if record["sender"] != index or record["acked"] is not None:
                            continue
                        row = db.execute("SELECT acked FROM outgoing WHERE id=?", (mid,)).fetchone()
                        if row and row[0] == 1:
                            record["acked"] = time.monotonic()

        try:
            ntfy = launch_ntfy()
            for channel in channels:
                channel.start(min(86400, args.rounds * len(PHASES) * args.phase_seconds
                                  + args.drain_seconds + 600))
            workers = [launch_worker(root) for root in roots]
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline and not all(c.status()["features"] for c in channels):
                time.sleep(1)
            if not all(c.status()["features"] for c in channels):
                raise RuntimeError("channel negotiation timed out")

            for round_index in range(args.rounds):
                for phase in PHASES:
                    # Restore both routes at the start of each phase.
                    signal_bridges(workers, signal.SIGCONT)
                    if ntfy is None or ntfy.poll() is not None:
                        ntfy = launch_ntfy()
                    if phase in ("primary_down", "both_down"):
                        paused = signal_bridges(workers, signal.SIGSTOP)
                    else:
                        paused = 0
                    if phase in ("fallback_down", "both_down"):
                        stop_process(ntfy)
                        ntfy = None
                    if phase == "recovery":
                        # Simulate a host manager restarting a crashed channel process.
                        victim = workers[0]
                        victim.kill()
                        victim.wait()
                        workers[0] = launch_worker(roots[0])
                    action = {"round": round_index + 1, "phase": phase, "bridges_paused": paused}
                    phase_actions.append(action)
                    print(json.dumps({"event": "phase", **action}), flush=True)
                    end = time.monotonic() + args.phase_seconds
                    next_send = time.monotonic()
                    while time.monotonic() < end:
                        if time.monotonic() >= next_send:
                            for index, channel in enumerate(channels):
                                text = f"soak {round_index + 1} {phase} {len(records)}"
                                mid = channel.send(text)
                                records[mid] = {"sender": index, "phase": phase,
                                                "text": text, "sent": time.monotonic(), "received": None, "acked": None}
                            next_send = time.monotonic() + args.interval
                        collect()
                        time.sleep(0.5)

            signal_bridges(workers, signal.SIGCONT)
            if ntfy is None or ntfy.poll() is not None:
                ntfy = launch_ntfy()
            deadline = time.monotonic() + args.drain_seconds
            while time.monotonic() < deadline:
                collect()
                if all(r["received"] is not None and r["acked"] is not None for r in records.values()):
                    break
                time.sleep(1)
            routes = {}
            phase_routes = {}
            for root in roots:
                with closing(AdaptiveTransport(root).db()) as db:
                    for route, outcome, count in db.execute(
                            "SELECT route,outcome,count(*) FROM attempts GROUP BY route,outcome"):
                        key = route + "/" + outcome
                        routes[key] = routes.get(key, 0) + count
                    for mid, route, outcome in db.execute("SELECT id,route,outcome FROM attempts"):
                        if mid in records:
                            counts = phase_routes.setdefault(records[mid]["phase"], {})
                            key = route + "/" + outcome
                            counts[key] = counts.get(key, 0) + 1
            phases = {}
            for phase in PHASES:
                group = [r for r in records.values() if r["phase"] == phase]
                latencies = [r["acked"] - r["sent"] for r in group if r["acked"] is not None]
                phases[phase] = {"sent": len(group), "received": sum(r["received"] is not None for r in group),
                    "acked": len(latencies), "ack_seconds_p50": percentile(latencies, .5),
                    "ack_seconds_p95": percentile(latencies, .95), "ack_seconds_max": round(max(latencies), 2) if latencies else None}
            complete = all(r["received"] is not None and r["acked"] is not None for r in records.values())
            report = {"event": "result", "complete": complete, "duplicate_deliveries": duplicate_deliveries,
                      "routes": routes, "phase_routes": phase_routes, "phases": phases, "faults": phase_actions}
            print(json.dumps(report), flush=True)
            data_iroh = any(c.get("iroh/accepted", 0) for c in phase_routes.values())
            if not complete or duplicate_deliveries or (args.require_iroh and not data_iroh):
                raise SystemExit(1)
        finally:
            signal_bridges(workers, signal.SIGCONT)
            for channel in channels:
                channel.stop()
            for process in workers:
                stop_process(process)
            stop_process(ntfy)


if __name__ == "__main__":
    main()
