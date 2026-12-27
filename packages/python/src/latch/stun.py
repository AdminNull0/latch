"""Small self-hosted STUN Binding responder for ICE discovery."""

import argparse
import asyncio
import ipaddress
import signal
import struct

from .security import IdentityRateLimiter

COOKIE = 0x2112A442


def binding_response(data, address):
    if len(data) < 20 or len(data) > 1200:
        return None
    kind, length, cookie = struct.unpack_from("!HHI", data)
    if kind != 1 or cookie != COOKIE or length % 4 or length + 20 != len(data):
        return None
    offset = 20
    while offset < len(data):
        if offset + 4 > len(data):
            return None
        _, size = struct.unpack_from("!HH", data, offset)
        offset += 4 + ((size + 3) & ~3)
        if offset > len(data):
            return None
    try:
        ip = ipaddress.ip_address(address[0])
        port = address[1] ^ (COOKIE >> 16)
        mask = struct.pack("!I", COOKIE) + data[8:20]
        mapped = bytes(a ^ b for a, b in zip(ip.packed, mask))
        value = struct.pack("!BBH", 0, 1 if ip.version == 4 else 2, port) + mapped
        attribute = struct.pack("!HH", 0x0020, len(value)) + value
        return struct.pack("!HHI", 0x0101, len(attribute), COOKIE) + data[8:20] + attribute
    except (ValueError, struct.error):
        return None


class StunResponder(asyncio.DatagramProtocol):
    def __init__(self):
        self.sources = IdentityRateLimiter(120, max_identities=4096)
        self.total = IdentityRateLimiter(12000, max_identities=1)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if not self.total.allow("all") or not self.sources.allow(addr[0]):
            return
        response = binding_response(data, addr)
        if response:
            self.transport.sendto(response, addr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-stun")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3478)
    args = parser.parse_args(argv)

    async def run():
        loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        transport, _ = await loop.create_datagram_endpoint(StunResponder, local_addr=(args.host, args.port))
        try:
            await stop.wait()
        finally:
            transport.close()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
