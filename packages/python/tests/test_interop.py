import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from latch.identity import Identity
from latch.peer import PeerClient, PeerServer

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(
    os.environ.get("LATCH_INTEROP") != "1" or shutil.which("node") is None,
    reason="Enable LATCH_INTEROP=1 with Node dependencies installed",
)


def test_node_client_python_server_tls():
    server = PeerServer(Identity.generate(), allow_bearer_invites=True)
    server.start()
    try:
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"])
        result = subprocess.run(["node", "scripts/interop_peer.mjs", "client"], cwd=ROOT,
                                input=token + "\n", text=True, capture_output=True, timeout=15, check=True)
        assert json.loads(result.stdout)["payload"]["echo"]["n"] == 7
    finally:
        server.stop()


def test_python_client_node_server_tls():
    process = subprocess.Popen(["node", "scripts/interop_peer.mjs", "server"], cwd=ROOT,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        # The server has its own socket and TLS handshake deadlines.
        token = process.stdout.readline().strip()
        assert token
        result = PeerClient(Identity.generate()).ask(token, task="tool.echo", args={"n": 7})
        assert result["payload"]["echo"]["n"] == 7
    finally:
        try:
            process.communicate("stop\n", timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
