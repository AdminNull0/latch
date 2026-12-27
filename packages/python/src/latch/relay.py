"""Optional allowlisted reverse TCP relay. Inner Latch TLS remains end to end."""

from __future__ import annotations

import argparse
import base64
import json
import queue
import secrets
import select
import signal
import socket
import ssl
import threading
import time
from pathlib import Path

from .framing import read_frame, write_frame
from .identity import Identity, InviteError, create_invite, verify_invite
from .privatefile import write_private_file
from .security import handshake_message, verify_client_proof
from .tlsutil import (assert_peer_certificate, build_tls_material, client_ssl_context,
                      peer_id_from_cert_pem, server_ssl_context)


def bridge(left, right, *, lifetime: float = 3600, idle: float = 60) -> None:
    """Copy opaque bytes between two connected sockets, with bounded lifetime."""
    deadline = time.monotonic() + lifetime
    last = time.monotonic()
    peers = (left, right)
    for sock in peers:
        sock.settimeout(2)
    try:
        while time.monotonic() < deadline and time.monotonic() - last < idle:
            # Keep all SSL operations and socket closure on this one thread.
            ready = [sock for sock in peers if isinstance(sock, ssl.SSLSocket) and sock.pending()]
            if not ready:
                ready, _, _ = select.select(peers, [], [], 0.5)
            for source in ready:
                try:
                    data = source.recv(65536)
                except (socket.timeout, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    continue
                if not data:
                    return
                destination = right if source is left else left
                destination.sendall(data)
                last = time.monotonic()
    except (OSError, ValueError):
        pass
    finally:
        for sock in peers:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def connect_relay(identity: Identity, token: str, expected_peer_id: str):
    invite = verify_invite(token)
    if invite["peer_id"] != expected_peer_id or invite.get("subject_peer_id") != identity.peer_id:
        raise InviteError("peer_mismatch")
    cert = invite.get("tls_cert")
    if not isinstance(cert, str) or peer_id_from_cert_pem(cert) != expected_peer_id:
        raise InviteError("tls_cert_required")
    raw = socket.create_connection((invite["address"]["host"], invite["address"]["port"]), timeout=10)
    try:
        sock = client_ssl_context(pinned_cert_pem=cert).wrap_socket(raw, server_hostname="localhost")
        assert_peer_certificate(sock, expected_peer_id=expected_peer_id, pinned_cert_pem=cert)
        write_frame(sock, {"type": "hello", "version": 2, "peer_id": identity.peer_id,
                           "public_key": identity.public_key_b64(), "invite": token})
        challenge = read_frame(sock, max_size=4096)
        if challenge.get("type") != "hello.challenge" or challenge.get("peer_id") != expected_peer_id:
            raise InviteError("peer_mismatch")
        signature = identity.sign(handshake_message(token, challenge["nonce"], identity.peer_id, expected_peer_id))
        write_frame(sock, {"type": "hello.proof", "signature": base64.b64encode(signature).decode("ascii")})
        if read_frame(sock, max_size=4096).get("type") != "hello.ok":
            raise InviteError("relay_auth_failed")
        return sock, invite
    except Exception:
        raw.close()
        raise


class RelayBroker:
    """Routes only configured target/client pairs. Never dials arbitrary addresses."""

    def __init__(self, identity: Identity, routes: dict[str, list[str]], *, host="127.0.0.1", port=0,
                 max_connections=256):
        self.identity, self.routes = identity, routes
        self.host, self.port = host, port
        self.slots = threading.BoundedSemaphore(max_connections)
        self.lock = threading.Lock()
        self.registrations = {}
        self.tickets = {}
        self.connections = set()
        self.stopped = threading.Event()
        self.material = None

    def start(self):
        self.material = build_tls_material(self.identity)
        self.context = server_ssl_context(self.material)
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((self.host, self.port))
        self.listener.listen(64)
        self.listener.settimeout(0.5)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        return self.port

    def invite(self, peer_id: str, role: str, advertise_host: str, ttl=3600):
        allowed = role == "register" and peer_id in self.routes
        allowed |= role == "connect" and any(peer_id in peers for peers in self.routes.values())
        if not allowed:
            raise ValueError("relay_role_denied")
        with self.lock:
            cert = self.material.cert_pem_text()
        return create_invite(self.identity, host=advertise_host, port=self.port, scopes=["relay." + role],
                             ttl_seconds=ttl, subject_peer_id=peer_id, tls_cert=cert)

    def rotate_tls(self):
        material = build_tls_material(self.identity)
        try:
            context = server_ssl_context(material)
        except Exception:
            material.close()
            raise
        with self.lock:
            previous = self.material
            self.material, self.context = material, context
        previous.close()

    def stop(self):
        self.stopped.set()
        self.listener.close()
        with self.lock:
            sockets = list(self.connections)
        for sock in sockets:
            try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass
        if self.material:
            self.material.close()

    def _accept(self):
        while not self.stopped.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.slots.acquire(False):
                raw.close()
                continue
            threading.Thread(target=self._connection, args=(raw,), daemon=True).start()

    def _connection(self, raw):
        sock = raw
        try:
            raw.settimeout(10)
            sock = self.context.wrap_socket(raw, server_side=True)
            with self.lock:
                self.connections.add(sock)
            hello = read_frame(sock, max_size=65536)
            if hello.get("type") != "hello" or hello.get("version") != 2:
                raise InviteError("malformed_handshake")
            token = hello["invite"]
            invite = verify_invite(token)
            peer = hello["peer_id"]
            if invite["peer_id"] != self.identity.peer_id or invite.get("subject_peer_id") != peer:
                raise InviteError("access_denied")
            nonce = secrets.token_hex(32)
            message = handshake_message(token, nonce, peer, self.identity.peer_id)
            write_frame(sock, {"type": "hello.challenge", "nonce": nonce, "peer_id": self.identity.peer_id})
            proof = read_frame(sock, max_size=4096)
            if proof.get("type") != "hello.proof":
                raise InviteError("client_auth_failed")
            verify_client_proof(hello["public_key"], peer, proof["signature"], message)
            verify_invite(token)
            write_frame(sock, {"type": "hello.ok"})
            request = read_frame(sock, max_size=4096)
            scopes = invite["scopes"]
            if request.get("type") == "relay.register" and "relay.register" in scopes and peer in self.routes:
                self._register(sock, peer, invite["expires"])
            elif request.get("type") == "relay.connect" and "relay.connect" in scopes:
                self._connect(sock, peer, request.get("target"), invite["expires"])
            elif request.get("type") == "relay.attach" and "relay.register" in scopes:
                self._attach(sock, peer, request.get("ticket"), invite["expires"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        finally:
            with self.lock:
                self.connections.discard(sock)
            sock.close()
            raw.close()
            self.slots.release()

    def _register(self, sock, peer, expires):
        outgoing = queue.Queue(maxsize=128)
        with self.lock:
            if peer in self.registrations:
                return
            write_frame(sock, {"type": "relay.registered"})
            self.registrations[peer] = outgoing
        try:
            sock.settimeout(10)
            last_received = time.monotonic()
            while not self.stopped.is_set():
                if time.time() >= expires or time.monotonic() - last_received > 90:
                    return
                while True:
                    try:
                        write_frame(sock, outgoing.get_nowait())
                    except queue.Empty:
                        break
                ready = isinstance(sock, ssl.SSLSocket) and sock.pending()
                if ready or select.select([sock], [], [], 0.1)[0]:
                    if read_frame(sock, max_size=4096).get("type") != "relay.heartbeat":
                        return
                    last_received = time.monotonic()
        finally:
            with self.lock:
                self.registrations.pop(peer, None)

    def _connect(self, sock, peer, target, expires):
        if not isinstance(target, str) or peer not in self.routes.get(target, []):
            write_frame(sock, {"type": "error", "error": "relay_denied"})
            return
        ticket = secrets.token_hex(32)
        entry = {"target": target, "attached": threading.Event(), "done": threading.Event(), "socket": None}
        with self.lock:
            registration = self.registrations.get(target)
            if not registration or len(self.tickets) >= 128:
                write_frame(sock, {"type": "error", "error": "relay_denied"})
                return
            self.tickets[ticket] = entry
        try:
            try:
                registration.put_nowait({"type": "relay.incoming", "ticket": ticket})
            except queue.Full:
                write_frame(sock, {"type": "error", "error": "relay_denied"})
                return
            if not entry["attached"].wait(10) or entry["socket"] is None:
                write_frame(sock, {"type": "error", "error": "relay_denied"})
                return
            write_frame(sock, {"type": "relay.ready"})
            bridge(sock, entry["socket"], lifetime=max(0, min(3600, expires - time.time(), entry["expires"] - time.time())))
        finally:
            with self.lock:
                self.tickets.pop(ticket, None)
            entry["done"].set()

    def _attach(self, sock, peer, ticket, expires):
        if not isinstance(ticket, str):
            return
        with self.lock:
            entry = self.tickets.get(ticket)
            if not entry or entry["target"] != peer or entry["socket"] is not None:
                return
            write_frame(sock, {"type": "relay.ready"})
            entry["socket"] = sock
            entry["expires"] = expires
            entry["attached"].set()
        entry["done"].wait(3700)


class RelayAgent:
    """Maintain an outbound registration for one loopback Latch server."""

    def __init__(self, identity, token, relay_peer_id, target_port):
        if not 1 <= target_port <= 65535:
            raise ValueError("invalid_port")
        self.identity, self.token, self.relay_peer_id = identity, token, relay_peer_id
        self.target_port = target_port
        self.slots = threading.BoundedSemaphore(32)

    def run(self, stop: threading.Event):
        while not stop.is_set():
            control = None
            try:
                control, invite = connect_relay(self.identity, self._token(), self.relay_peer_id)
                if "relay.register" not in invite["scopes"]:
                    raise InviteError("scope_denied")
                write_frame(control, {"type": "relay.register"})
                if read_frame(control, max_size=4096).get("type") != "relay.registered":
                    raise InviteError("relay_denied")
                control.settimeout(10)
                heartbeat_at = time.monotonic() + 20
                while not stop.is_set():
                    if time.time() >= invite["expires"]:
                        break
                    if time.monotonic() >= heartbeat_at:
                        write_frame(control, {"type": "relay.heartbeat"})
                        heartbeat_at = time.monotonic() + 20
                    ready = isinstance(control, ssl.SSLSocket) and control.pending()
                    if ready or select.select([control], [], [], 0.2)[0]:
                        msg = read_frame(control, max_size=4096)
                        if msg.get("type") == "relay.incoming" and self.slots.acquire(False):
                            threading.Thread(target=self._attach, args=(msg.get("ticket"),), daemon=True).start()
            except (OSError, ValueError, KeyError):
                pass
            finally:
                if control:
                    control.close()
            stop.wait(3)

    def _attach(self, ticket):
        outer = local = None
        try:
            outer, _ = connect_relay(self.identity, self._token(), self.relay_peer_id)
            local = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            write_frame(outer, {"type": "relay.attach", "ticket": ticket})
            if read_frame(outer, max_size=4096).get("type") == "relay.ready":
                bridge(outer, local)
        except (OSError, ValueError):
            pass
        finally:
            for sock in (outer, local):
                if sock:
                    sock.close()
            self.slots.release()

    def _token(self):
        if isinstance(self.token, Path):
            return self.token.read_text(encoding="ascii").strip()
        return self.token


def relay_dialer(identity: Identity, token: str, expected_relay_id: str):
    """Return a PeerClient dialer. The inner connection still verifies target TLS."""
    def dial(_host: str, _port: int, target: str):
        current = token.read_text(encoding="ascii").strip() if isinstance(token, Path) else token
        outer, invite = connect_relay(identity, current, expected_relay_id)
        try:
            if "relay.connect" not in invite["scopes"]:
                raise InviteError("scope_denied")
            write_frame(outer, {"type": "relay.connect", "target": target})
            if read_frame(outer, max_size=4096).get("type") != "relay.ready":
                raise InviteError("relay_denied")
            local, proxy = socket.socketpair()
            threading.Thread(target=bridge, args=(outer, proxy), daemon=True).start()
            return local
        except Exception:
            outer.close()
            raise
    return dial


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-relay")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--identity", required=True, type=Path)
    serve.add_argument("--routes", required=True, type=Path)
    serve.add_argument("--invites-dir", required=True, type=Path)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--advertise-host", default="127.0.0.1")
    serve.add_argument("--port", default=18793, type=int)
    agent = sub.add_parser("agent")
    agent.add_argument("--identity", required=True, type=Path)
    agent.add_argument("--invite", required=True, type=Path)
    agent.add_argument("--relay-peer-id", required=True)
    agent.add_argument("--target-port", required=True, type=int)
    forward = sub.add_parser("forward")
    forward.add_argument("--identity", required=True, type=Path)
    forward.add_argument("--invite", required=True, type=Path)
    forward.add_argument("--relay-peer-id", required=True)
    forward.add_argument("--target-peer-id", required=True)
    forward.add_argument("--port", type=int, default=18795)
    args = parser.parse_args(argv)
    stopped = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    try:
        if args.command == "agent":
            RelayAgent(Identity.load(args.identity), args.invite, args.relay_peer_id, args.target_port).run(stopped)
            return 0
        if args.command == "forward":
            dial = relay_dialer(Identity.load(args.identity), args.invite, args.relay_peer_id)
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", args.port))
            listener.listen(32)
            listener.settimeout(0.5)
            slots = threading.BoundedSemaphore(32)
            def forward_connection(local):
                remote = None
                try:
                    remote = dial("", 0, args.target_peer_id)
                    bridge(local, remote)
                except (OSError, ValueError):
                    pass
                finally:
                    local.close()
                    if remote:
                        remote.close()
                    slots.release()
            try:
                while not stopped.is_set():
                    try:
                        local, _ = listener.accept()
                    except socket.timeout:
                        continue
                    if not slots.acquire(False):
                        local.close()
                        continue
                    threading.Thread(target=forward_connection, args=(local,), daemon=True).start()
            finally:
                listener.close()
            return 0
        from .mailbox import valid_peer
        routes = json.loads(args.routes.read_text())
        if not isinstance(routes, dict) or not routes or any(
            not valid_peer(target) or not isinstance(peers, list) or not peers
            or any(not valid_peer(peer) for peer in peers) for target, peers in routes.items()
        ):
            raise ValueError("invalid_routes")
        identity = Identity.load(args.identity) if args.identity.exists() else Identity.generate()
        if not args.identity.exists():
            identity.save(args.identity)
        broker = RelayBroker(identity, routes, host=args.host, port=args.port)
        try:
            broker.start()
            rotation = time.monotonic() + 604800
            while not stopped.is_set():
                if time.monotonic() >= rotation:
                    broker.rotate_tls()
                    rotation = time.monotonic() + 604800
                for role, peers in (("register", routes), ("connect", {p for ps in routes.values() for p in ps})):
                    for peer in peers:
                        write_private_file(args.invites_dir / f"{peer}.{role}.invite",
                                           broker.invite(peer, role, args.advertise_host) + "\n")
                write_private_file(args.invites_dir / "relay.json", json.dumps({"peer_id": identity.peer_id}))
                stopped.wait(min(1800, max(0, rotation - time.monotonic())))
        finally:
            broker.stop()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
