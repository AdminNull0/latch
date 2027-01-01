"""Bounded coverage-guided mutation of the signed envelope parser."""
import argparse
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory

from latch.channel import Channel, pair, setup
from latch.secure_mail import canonical, seal, verify_envelope


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=9180)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 100000:
        parser.error("iterations must be between 1 and 100000")
    rng = random.Random(args.seed)
    with TemporaryDirectory() as directory:
        root = Path(directory)
        first = setup(root / "a", "A")
        second = setup(root / "b", "B", first, first["descriptor"]["peer_id"])
        pair(root / "a", second, second["descriptor"]["peer_id"])
        a, b = Channel(root / "a"), Channel(root / "b")
        envelope = seal(a.identity, b.public, b.identity.peer_id, "fuzz seed")
        corpus = [canonical(envelope), b"{}", b"null", b"[]"]
        covered = set()
        accepted = rejected = 0

        def trace(frame, event, arg):
            if event == "line" and frame.f_globals.get("__name__") == "latch.secure_mail":
                covered.add(frame.f_lineno)
            return trace

        sys.settrace(trace)
        try:
            verify_envelope(envelope, a.public)
        finally:
            sys.settrace(None)
        for index in range(args.iterations):
            data = bytearray(rng.choice(corpus))
            if rng.randrange(2) == 0:
                obj = dict(envelope)
                key = rng.choice(list(obj))
                obj[key] = rng.choice([None, True, -1, 2**100, [], {}, "", "!", rng.randbytes(8).hex()])
                data = bytearray(canonical(obj))
            elif data:
                pos = rng.randrange(len(data))
                action = rng.randrange(3)
                if action == 0:
                    data[pos] ^= 1 << rng.randrange(8)
                elif action == 1:
                    del data[pos:pos + rng.randint(1, 16)]
                else:
                    data[pos:pos] = rng.randbytes(rng.randint(1, 8))
            if len(data) > 12000:
                continue
            previous = len(covered)
            sys.settrace(trace)
            try:
                value = json.loads(data)
                verify_envelope(value, a.public)
                if canonical(value) != canonical(envelope):
                    raise RuntimeError("a modified signed envelope was accepted")
                accepted += 1
            except (ValueError, TypeError, UnicodeError, RecursionError):
                rejected += 1
            except Exception as exc:
                raise RuntimeError(f"unexpected parser failure at seed={args.seed} iteration={index}") from exc
            finally:
                sys.settrace(None)
            if len(covered) > previous and len(corpus) < 128:
                corpus.append(bytes(data))
        print(json.dumps({"suite": "envelope-fuzz", "seed": args.seed, "iterations": args.iterations,
                          "accepted": accepted, "rejected": rejected, "covered_lines": len(covered),
                          "corpus": len(corpus)}))


if __name__ == "__main__":
    main()
