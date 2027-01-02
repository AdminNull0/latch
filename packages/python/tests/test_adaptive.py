import asyncio
from contextlib import closing
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import pytest

from latch.adaptive import AdaptiveTransport, validate_routes
from latch.channel import Channel, setup, pair
from latch.iroh_bridge import ALPN, handle, material, send, inbox, store
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import canonical, seal


def paired(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    offer_a = setup(a, "A")
    offer_b = setup(b, "B", offer_a, offer_a["descriptor"]["peer_id"])
    pair(a, offer_b, offer_b["descriptor"]["peer_id"])
    return a, b


def message(a):
    identity, public, peer = material(a)
    return seal(identity, peer, peer["peer_id"], "test payload"), public


def test_route_configuration():
    assert validate_routes({"v": 1, "routes": ["iroh", "ntfy"]}) == ["iroh", "ntfy"]
    for routes in ([], ["ntfy", "ntfy"], ["https://evil.example"], [None]):
        with pytest.raises(ValueError):
            validate_routes({"v": 1, "routes": routes})


def test_production_channel_requires_explicit_route_policy(tmp_path):
    a, _ = paired(tmp_path)
    with pytest.raises(ValueError, match="production_requires"):
        Channel(a, production=True)
    (a / "routes.json").write_text(json.dumps({"v": 1, "routes": ["ntfy"]}))
    with pytest.raises(ValueError, match="production_requires"):
        Channel(a, production=True)
    (a / "privacy.json").write_text(json.dumps({"v": 1, "allowed_routes": ["iroh"]}))
    with pytest.raises(ValueError, match="privacy policy"):
        Channel(a, production=True)
    (a / "privacy.json").write_text(json.dumps({"v": 1, "allowed_routes": ["ntfy"]}))
    assert Channel(a, production=True).transport.routes == ["ntfy"]
    with pytest.raises(ValueError, match="production_requires"):
        Channel(a, transport=object(), production=True)


def test_fallback_and_persistent_health(tmp_path):
    a, b = paired(tmp_path)
    (a / "routes.json").write_text(json.dumps({"v": 1, "routes": ["iroh", "ntfy"]}))
    received = []
    class Server(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(json.loads(raw))
            body = json.dumps({"event": "message", "topic": self.path[1:], "id": "event-1"}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        transport = AdaptiveTransport(a)
        transport.ntfy = NtfyTransport("http://127.0.0.1:" + str(server.server_port), allow_local_http=True)
        transport._failed("iroh", "send")
        env, public = message(a)
        assert transport.publish("topic", env, public) == "event-1"
        assert received == [env]
        assert not AdaptiveTransport(a)._available("iroh", "send")
        bad = dict(env, signature="00" * 64)
        with pytest.raises(ValueError):
            transport.publish("topic", bad, public)
        assert len(received) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_iroh_direct_signed_delivery(tmp_path):
    iroh = pytest.importorskip("iroh")
    a, b = paired(tmp_path)
    env, _ = message(a)
    identity, public, peer = material(b)
    async def run():
        ep = await iroh.Endpoint.bind(iroh.EndpointOptions(
            preset=iroh.preset_minimal(), secret_key=identity.seed,
            bind_addr="127.0.0.1:0", alpns=[ALPN], relay_mode=iroh.RelayMode.disabled()))
        try:
            addr = ep.addr()
            async def accept():
                incoming = await ep.accept_next()
                conn = await (await incoming.accept()).connect()
                await handle(conn, b, public, peer)
            task = asyncio.create_task(accept())
            try:
                await asyncio.wait_for(send(a, canonical(env), address=addr), timeout=40)
                await asyncio.wait_for(task, timeout=5)
            finally:
                task.cancel()
        finally:
            await ep.close()
    asyncio.run(run())
    with closing(inbox(b)) as db:
        assert json.loads(db.execute("SELECT envelope FROM inbox").fetchone()[0]) == env
    _, public, peer = material(b)
    store(b, canonical(env), public, peer)
    with closing(inbox(b)) as db:
        assert db.execute("SELECT revision FROM inbox").fetchone()[0] == 2


def test_invalid_incoming_never_stored(tmp_path):
    a, b = paired(tmp_path)
    env, _ = message(a)
    _, public, peer = material(b)
    with pytest.raises(ValueError):
        store(b, canonical(dict(env, signature="00" * 64)), public, peer)
    assert not (b / "iroh-inbox.sqlite").exists()


@pytest.mark.parametrize("status", [429, 403])
def test_http_failure_policy(tmp_path, status):
    a, _ = paired(tmp_path)
    (a / "routes.json").write_text(json.dumps({"v": 1, "routes": ["ntfy"]}))
    class Server(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(status)
            self.send_header("Retry-After", "3600")
            self.end_headers()
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        transport = AdaptiveTransport(a)
        transport.ntfy = NtfyTransport("http://127.0.0.1:" + str(server.server_port), allow_local_http=True)
        env, public = message(a)
        if status == 403:
            with pytest.raises(PermissionError):
                transport.publish("topic", env, public)
            assert transport._available("ntfy", "send")
        else:
            with pytest.raises(OSError):
                transport.publish("topic", env, public)
            assert not AdaptiveTransport(a)._available("ntfy", "send")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
