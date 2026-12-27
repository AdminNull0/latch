import pytest
import json
import os
import socket
import subprocess
import sys
import time

pytest.importorskip("aioquic")

from latch.identity import Identity, InviteError
from latch.peer import PeerClient, PeerServer
from latch.quic import QuicGateway, quic_dialer


def test_quic_tunnel_pins_target_and_authenticates_inner_session(tmp_path):
    target, client, stranger = (Identity.generate() for _ in range(3))
    server = PeerServer(target)
    _, port = server.start()
    gateway = QuicGateway(target, port)
    gateway.start()
    try:
        descriptor = gateway.invite("127.0.0.1")
        token = server.invite(advertise_host="127.0.0.1", subject_peer_id=client.peer_id, scopes=["tool.echo"])
        with pytest.raises(InviteError, match="peer_mismatch"):
            quic_dialer(descriptor, stranger.peer_id)
        peer = PeerClient(client, expected_peer_id=target.peer_id, dialer=quic_dialer(descriptor, target.peer_id))
        result = peer.ask(token, task="tool.echo", args={"transport": "quic"})
        assert result["payload"]["echo"]["transport"] == "quic"
        gateway.rotate_tls()
        new_descriptor = gateway.invite("127.0.0.1")
        peer = PeerClient(client, expected_peer_id=target.peer_id, dialer=quic_dialer(new_descriptor, target.peer_id))
        assert peer.ask(token, task="tool.echo")["type"] == "task.result"
        if os.environ.get("LATCH_INTEROP") == "1":
            client.save(tmp_path / "identity.json")
            (tmp_path / "descriptor").write_text(new_descriptor)
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                forward_port = reserve.getsockname()[1]
            process = subprocess.Popen([sys.executable, "-m", "latch.quic", "forward",
                "--descriptor", str(tmp_path / "descriptor"), "--expected-peer-id", target.peer_id,
                "--port", str(forward_port)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        socket.create_connection(("127.0.0.1", forward_port), timeout=0.2).close()
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() > deadline:
                            raise AssertionError("forwarder_start_failed")
                        time.sleep(0.05)
                request = {"serverId": target.peer_id, "forwardPort": forward_port, "token": token}
                node = subprocess.run(["node", "scripts/interop_peer.mjs", "quic", str(tmp_path / "identity.json")],
                                      input=json.dumps(request) + "\n", text=True, capture_output=True,
                                      timeout=20, check=True)
                assert json.loads(node.stdout)["payload"]["echo"]["quic"] is True
            finally:
                process.terminate()
                process.communicate(timeout=10)
    finally:
        gateway.stop()
        server.stop()
