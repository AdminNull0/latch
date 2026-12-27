#!/usr/bin/env python3
"""Claude peer for Docker L1 test."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from latch.identity import Identity
from latch.peer import PeerClient

SHARED = Path(os.environ.get("LATCH_SHARED", "/shared"))
ENCRYPTED = os.environ.get("LATCH_ENCRYPTED", "0") == "1"
TIMEOUT = float(os.environ.get("LATCH_WAIT_TIMEOUT", "30"))


def wait_ready() -> str:
    ready = SHARED / "ready"
    invite = SHARED / "invite.txt"
    deadline = time.time() + TIMEOUT
    while time.time() < deadline:
        if ready.exists() and invite.exists() and invite.stat().st_size > 0:
            return invite.read_text(encoding="utf-8").strip()
        time.sleep(0.2)
    raise SystemExit("timeout waiting for grok invite")


def main() -> None:
    token = wait_ready()
    identity = Identity.generate()
    result = PeerClient(identity, encrypted=ENCRYPTED).ask(token)
    print(json.dumps(result, indent=2), flush=True)
    assert result["type"] == "task.result"
    assert result["payload"]["client_peer_id"] == identity.peer_id
    assert result["payload"]["server_peer_id"] == result["from"]
    print("CONTAINER_E2E_OK", flush=True)


if __name__ == "__main__":
    main()
