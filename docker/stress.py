"""Run inside the verification container against a real TLS Latch server."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import statistics
import time

from latch.identity import Identity
from latch.peer import PeerClient, PeerServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args()
    if not 0 < args.seconds <= 3600 or not 1 <= args.workers <= 128:
        parser.error("invalid load settings")
    server_id, client_id = Identity.generate(), Identity.generate()
    server = PeerServer(server_id, requests_per_minute=1000000, max_connections=args.workers * 2)
    server.start()
    token = server.invite(advertise_host="127.0.0.1", subject_peer_id=client_id.peer_id, scopes=["tool.echo"])
    deadline = time.monotonic() + args.seconds

    def worker(_):
        samples, errors = [], 0
        peer = PeerClient(client_id, expected_peer_id=server_id.peer_id)
        try:
            with peer.session(token) as session:
                while time.monotonic() < deadline:
                    start = time.perf_counter()
                    try:
                        result = session.ask(task="tool.echo", args={"value": 1})
                        if result["type"] != "task.result":
                            errors += 1
                        else:
                            samples.append((time.perf_counter() - start) * 1000)
                    except (OSError, ValueError, RuntimeError):
                        errors += 1
                        break
        except (OSError, ValueError, RuntimeError):
            errors += 1
        return samples, errors

    try:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            results = list(pool.map(worker, range(args.workers)))
        samples = sorted(value for values, _ in results for value in values)
        errors = sum(n for _, n in results)
        def percentile(p):
            return round(samples[min(len(samples) - 1, int(len(samples) * p))], 3) if samples else None
        print(json.dumps({"requests": len(samples), "errors": errors, "workers": args.workers,
                          "latency_ms": {"p50": percentile(.5), "p95": percentile(.95), "p99": percentile(.99)},
                          "mean_ms": round(statistics.mean(samples), 3) if samples else None}))
        return int(errors > 0 or not samples)
    finally:
        server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
