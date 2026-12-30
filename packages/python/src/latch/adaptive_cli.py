"""Local administration and Node bridge for the adaptive transport."""
import argparse
import asyncio
import json
from pathlib import Path
import sys

from .adaptive import AdaptiveTransport, validate_routes
from .iroh_bridge import LIMIT, material, serve
from .secure_mail import _new_file


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("configure", "listen", "read", "publish", "status", "metrics"))
    parser.add_argument("state", type=Path)
    parser.add_argument("--routes", default="iroh,ntfy")
    args = parser.parse_args()
    try:
        root = args.state.resolve()
        if args.operation == "configure":
            config = {"v": 1, "routes": args.routes.split(",")}
            validate_routes(config)
            material(root)  # Require an existing, pinned pairing.
            path = root / "routes.json"
            if path.exists():
                raise ValueError("routes already configured; close and remove the file to reconfigure")
            _new_file(path, config, private=True)
            result = {"status": "configured", "routes": config["routes"]}
        elif args.operation == "listen":
            asyncio.run(serve(root))
            return
        else:
            transport = AdaptiveTransport(root)
            identity, public, peer = material(root)
            config = json.loads((root / "channel.json").read_text(encoding="utf-8"))
            if args.operation == "read":
                result = transport.read_events(config["topic"], identity.peer_id, {peer["peer_id"]: peer})
            elif args.operation == "publish":
                raw = sys.stdin.buffer.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise ValueError("message too large")
                result = transport.publish(config["topic"], json.loads(raw), public)
            elif args.operation == "metrics":
                from contextlib import closing
                with closing(transport.db()) as db:
                    result = {"attempts": [dict(zip(("id", "route", "outcome", "elapsed_ms", "at"), row))
                        for row in db.execute("SELECT id,route,outcome,elapsed_ms,at FROM attempts ORDER BY seq DESC LIMIT 100")]}
                import sqlite3
                channel_db = root / "channel.sqlite"
                result["received"] = []
                if channel_db.exists():
                    with closing(sqlite3.connect(channel_db.as_uri() + "?mode=ro", uri=True)) as db:
                        for (key,) in db.execute("SELECT id FROM events ORDER BY rowid DESC LIMIT 100"):
                            parts = key.split(":")
                            if len(parts) >= 3 and parts[0] in ("iroh", "ntfy"):
                                result["received"].append({"id": parts[-1], "route": parts[0]})
            else:
                from contextlib import closing
                with closing(transport.db()) as db:
                    result = {"routes": transport.routes, "health": [
                        dict(zip(("route", "direction", "until", "failures"), row))
                        for row in db.execute("SELECT route,direction,until,failures FROM health")]}
        print(json.dumps(result, separators=(",", ":")))
    except Exception:
        # The bridge has no reason to expose local paths or envelope contents.
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
