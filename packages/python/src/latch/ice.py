"""Authenticated ICE candidate exchange and a loopback UDP bridge for QUIC."""

from __future__ import annotations

import asyncio
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import signal
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import Identity, InviteError
from .privatefile import write_private_file


def _encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode(text):
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def verify_offer(offer: str, expected_peer_id: str):
    try:
        if len(offer) > 32768:
            raise ValueError()
        body, signature = offer.split(".")
        raw = _decode(body)
        data = json.loads(raw)
        key = _decode(data["public_key"])
        if hashlib.sha256(key).hexdigest() != expected_peer_id or data["peer_id"] != expected_peer_id:
            raise ValueError()
        Ed25519PublicKey.from_public_bytes(key).verify(_decode(signature), b"latch-ice-v1\n" + raw)
        if data["expires"] <= time.time() or data["role"] not in ("controlling", "controlled"):
            raise ValueError()
        if (not isinstance(data["username"], str) or not 4 <= len(data["username"]) <= 256
                or not isinstance(data["password"], str) or not 16 <= len(data["password"]) <= 256
                or not isinstance(data["candidates"], list) or len(data["candidates"]) > 32):
            raise ValueError()
        return data
    except Exception as exc:
        raise InviteError("invalid_ice_offer") from exc


class IceLink:
    """One ICE association. Exchange private signed offers through a trusted channel."""

    def __init__(self, identity: Identity, expected_peer_id: str, *, controlling: bool,
                 stun_server=None, allow_private=False):
        from aioice import Connection
        self.identity, self.expected = identity, expected_peer_id
        self.controlling, self.allow_private = controlling, allow_private
        self.connection = Connection(ice_controlling=controlling, stun_server=stun_server)
        self.transport = None
        self.tasks = []

    async def offer(self, ttl=300):
        if not 30 <= ttl <= 600:
            raise ValueError("invalid_ttl")
        await self.connection.gather_candidates()
        data = {"peer_id": self.identity.peer_id, "public_key": _encode(self.identity.public_key_bytes),
                "role": "controlling" if self.controlling else "controlled", "expires": int(time.time()) + ttl,
                "username": self.connection.local_username, "password": self.connection.local_password,
                "candidates": [c.to_sdp() for c in self.connection.local_candidates][:32]}
        raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        return _encode(raw) + "." + _encode(self.identity.sign(b"latch-ice-v1\n" + raw))

    async def connect(self, remote_offer, *, timeout=30):
        from aioice import Candidate
        data = verify_offer(remote_offer, self.expected)
        role = "controlling" if self.controlling else "controlled"
        if data["role"] == role:
            raise InviteError("ice_role_conflict")
        self.connection.remote_username = data["username"]
        self.connection.remote_password = data["password"]
        for value in data["candidates"]:
            candidate = Candidate.from_sdp(value)
            try:
                ip = ipaddress.ip_address(candidate.host)
            except ValueError:
                continue
            if (candidate.component != 1 or candidate.transport.lower() != "udp" or ip.is_multicast
                    or ip.is_unspecified or ip.is_link_local or (not self.allow_private and not ip.is_global)):
                continue
            await self.connection.add_remote_candidate(candidate)
        await self.connection.add_remote_candidate(None)
        await asyncio.wait_for(self.connection.connect(), timeout)

    async def udp_bridge(self, *, target_port=None):
        """Bridge ICE datagrams to a fixed local QUIC gateway or one local QUIC client."""
        if self.transport:
            raise RuntimeError("bridge_already_running")
        if target_port is not None and not 1 <= target_port <= 65535:
            raise ValueError("invalid_target_port")
        link = self
        class Proxy(asyncio.DatagramProtocol):
            def __init__(self):
                self.queue = asyncio.Queue(maxsize=256)
                self.remote = ("127.0.0.1", target_port) if target_port else None

            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                if self.remote is None:
                    self.remote = addr
                if addr != self.remote or len(data) > 65507:
                    return
                try:
                    self.queue.put_nowait(data)
                except asyncio.QueueFull:
                    pass

            async def outbound(self):
                while True:
                    await link.connection.send(await self.queue.get())

            async def inbound(self):
                while True:
                    data = await link.connection.recv()
                    if self.remote:
                        self.transport.sendto(data, self.remote)

        transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
            Proxy, local_addr=("127.0.0.1", 0))
        self.transport = transport
        self.tasks = [asyncio.create_task(protocol.outbound()), asyncio.create_task(protocol.inbound())]
        return transport.get_extra_info("sockname")[1]

    async def close(self):
        for task in self.tasks:
            task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        if self.transport:
            self.transport.close()
        await self.connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-ice")
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--expected-peer-id", required=True)
    parser.add_argument("--role", choices=["controlling", "controlled"], required=True)
    parser.add_argument("--offer-out", required=True, type=Path)
    parser.add_argument("--offer-in", required=True, type=Path)
    parser.add_argument("--target-port", type=int)
    parser.add_argument("--stun-host")
    parser.add_argument("--stun-port", type=int, default=3478)
    parser.add_argument("--allow-private", action="store_true")
    args = parser.parse_args(argv)

    async def run():
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        stun = (args.stun_host, args.stun_port) if args.stun_host else None
        link = IceLink(Identity.load(args.identity), args.expected_peer_id,
                       controlling=args.role == "controlling", stun_server=stun,
                       allow_private=args.allow_private)
        try:
            write_private_file(args.offer_out, await link.offer() + "\n")
            deadline = time.monotonic() + 300
            while not args.offer_in.exists() and not stop.is_set():
                if time.monotonic() > deadline:
                    raise TimeoutError("ice_offer_timeout")
                await asyncio.sleep(0.25)
            if stop.is_set():
                return
            await link.connect(args.offer_in.read_text(encoding="ascii").strip())
            port = await link.udp_bridge(target_port=args.target_port)
            print(json.dumps({"status": "connected", "local_udp_port": port}), flush=True)
            await stop.wait()
        finally:
            await link.close()
            args.offer_out.unlink(missing_ok=True)

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
