#!/usr/bin/env python3
"""Local two-peer Latch TLS demo. Exit 0 on success."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python" / "src"))

from latch.identity import Identity  # noqa: E402
from latch.peer import PeerClient, PeerServer  # noqa: E402


def main() -> int:
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0)
    host, port = server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", subject_peer_id=claude.peer_id)
        print(json.dumps({"grok_peer_id": grok.peer_id, "listen": f"{host}:{port}", "invite_len": len(token)}))
        result = PeerClient(claude).ask(token)
        print(json.dumps(result, indent=2))
        ok = (
            result.get("type") == "task.result"
            and result.get("payload", {}).get("client_peer_id") == claude.peer_id
            and result.get("payload", {}).get("server_peer_id") == grok.peer_id
        )
        print("OK" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
