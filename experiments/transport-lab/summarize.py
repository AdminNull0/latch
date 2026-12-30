"""Summarize verified JSONL benchmark records without external dependencies."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
args = parser.parse_args()
rows = defaultdict(dict)
connections = {}
expected_hashes = {}
block = bytes(range(256)) * 64


def expected_hash(size):
    if size not in expected_hashes:
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            part = block[:min(remaining, len(block))]
            digest.update(part)
            remaining -= len(part)
        expected_hashes[size] = digest.hexdigest()
    return expected_hashes[size]


for path in sorted(args.directory.glob("*.jsonl")):
    records = [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines()]
    if any(record.get("status") == "failed" for record in records):
        raise ValueError(f"failed run: {path}")
    for record in records:
        if record.get("status") != "verified":
            continue
        mode, size, number = record["mode"], record["bytes"], record["round"]
        if record["sha256"] != expected_hash(size):
            raise ValueError(f"unexpected payload hash: {mode} {size} {number}")
        if number in rows[mode, size]:
            raise ValueError(f"duplicate round: {mode} {size} {number}")
        rows[mode, size][number] = record["seconds"]
        connections[mode] = record["connect_ms"]

modes = sorted(connections)
sizes = sorted({size for _, size in rows})
labels = {1: "1 B", 1024: "1 KiB", 131072: "128 KiB", 1048576: "1 MiB",
          10485760: "10 MiB", 104857600: "100 MiB"}
print("| Payload | " + " | ".join(modes) + " |")
print("|---|" + "---:|" * len(modes))
for size in sizes:
    cells = []
    for mode in modes:
        values = rows.get((mode, size), {})
        if not values:
            cells.append("—")
            continue
        seconds = median(values.values())
        cells.append((f"{seconds * 1000:.2f} ms" if seconds < 1 else f"{seconds:.3f} s")
                     + f" (n={len(values)})")
    print("| " + labels.get(size, f"{size} B") + " | " + " | ".join(cells) + " |")
print()
print("| Mode | Connection setup (ms) |")
print("|---|---:|")
for mode in modes:
    print(f"| {mode} | {connections[mode]:.2f} |")
