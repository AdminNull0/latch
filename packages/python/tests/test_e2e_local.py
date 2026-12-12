from __future__ import annotations

from latch.identity import Identity
from latch.peer import PeerClient, PeerServer


def test_two_peers_local_handoff():
    grok = Identity.generate()
    claude = Identity.generate()
    server = PeerServer(grok, host="127.0.0.1", port=0)
    _host, port = server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1")
        result = PeerClient(claude).ask(token)
        assert result["type"] == "task.result"
        assert result["payload"]["done"] == 3
        assert result["payload"]["pending"] == 2
        assert result["payload"]["files_edited"] == 2
        assert result["payload"]["errors"] == 1
    finally:
        server.stop()
