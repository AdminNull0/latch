#!/usr/bin/env python3
"""Grok peer for Docker L1 test."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from latch.identity import Identity
from latch.peer import PeerServer

SHARED = Path(os.environ.get("LATCH_SHARED", "/shared"))
PORT = int(os.environ.get("LATCH_PORT", "18792"))
ADVERTISE = os.environ.get("LATCH_ADVERTISE_HOST", "grok")
ENCRYPTED = os.environ.get("LATCH_ENCRYPTED", "0") == "1"


def main() -> None:
    SHARED.mkdir(parents=True, exist_ok=True)
    identity = Identity.generate()
    identity.save("/tmp/grok.json")
    # The isolated L1 demo intentionally shares a transferable invite.
    server = PeerServer(identity, host="0.0.0.0", port=PORT, encrypted=ENCRYPTED, allow_bearer_invites=True)
    host, port = server.start()
    token = server.invite(advertise_host=ADVERTISE)
    (SHARED / "invite.txt").write_text(token, encoding="utf-8")
    (SHARED / "ready").write_text("1", encoding="utf-8")
    print(
        json.dumps(
            {
                "role": "grok",
                "peer_id": identity.peer_id,
                "listen": f"{host}:{port}",
                "encrypted": ENCRYPTED,
                "invite_len": len(token),
            }
        ),
        flush=True,
    )
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
