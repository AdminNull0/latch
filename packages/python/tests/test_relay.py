import threading
import time
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from latch.identity import Identity, InviteError
from latch.peer import PeerClient, PeerServer
from latch.relay import RelayAgent, RelayBroker, relay_dialer
from latch.privatefile import write_private_file


def test_reverse_relay_preserves_inner_tls_and_acl(tmp_path):
    target, client, stranger, relay_id = (Identity.generate() for _ in range(4))
    server = PeerServer(target)
    _, target_port = server.start()
    broker = RelayBroker(relay_id, {target.peer_id: [client.peer_id]}, max_connections=16)
    broker.start()
    stop = threading.Event()
    agent = None
    try:
        register = broker.invite(target.peer_id, "register", "127.0.0.1")
        connect = broker.invite(client.peer_id, "connect", "127.0.0.1")
        agent = threading.Thread(target=RelayAgent(target, register, relay_id.peer_id, target_port).run,
                                 args=(stop,), daemon=True)
        agent.start()
        deadline = time.monotonic() + 10
        while target.peer_id not in broker.registrations:
            if time.monotonic() > deadline:
                raise AssertionError("relay registration timeout")
            time.sleep(0.05)
        token = server.invite(advertise_host="127.0.0.1", scopes=["tool.echo"], subject_peer_id=client.peer_id)
        proxied = PeerClient(client, expected_peer_id=target.peer_id,
                             dialer=relay_dialer(client, connect, relay_id.peer_id))
        result = proxied.ask(token, task="tool.echo", args={"value": 42})
        assert result["payload"]["echo"]["value"] == 42
        def exercise(index):
            response = proxied.ask(token, task="tool.echo", args={"value": index})
            path = tmp_path / f"result-{index}.json"
            write_private_file(path, json.dumps({"value": response["payload"]["echo"]["value"]}))
            return path, index
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(exercise, range(24)))
        for path, index in results:
            assert json.loads(path.read_text()) == {"value": index}
        with pytest.raises(InviteError):
            relay_dialer(stranger, connect, relay_id.peer_id)("unused", 1, target.peer_id)
        with pytest.raises(InviteError):
            relay_dialer(client, connect, relay_id.peer_id)("unused", 1, stranger.peer_id)
    finally:
        stop.set()
        broker.stop()
        server.stop()
        if agent:
            agent.join(timeout=3)
