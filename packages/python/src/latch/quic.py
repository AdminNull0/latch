"""Optional QUIC tunnel for the authenticated inner Latch TLS protocol."""

from __future__ import annotations

import asyncio
import argparse
import signal
import socket
import ssl
import threading
import time
from pathlib import Path

from .identity import Identity, InviteError, create_invite, verify_invite
from .tlsutil import build_tls_material, peer_id_from_cert_pem
from .privatefile import write_private_file
from .relay import bridge

ALPN = ["latch-tunnel/1"]


async def _pump(reader, writer, other_reader, other_writer):
    async def copy(source, destination):
        while data := await source.read(65536):
            destination.write(data)
            await destination.drain()
        if destination.can_write_eof():
            destination.write_eof()

    tasks = [asyncio.create_task(copy(reader, other_writer)),
             asyncio.create_task(copy(other_reader, writer))]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED, timeout=3600)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        for stream in (writer, other_writer):
            stream.close()


class QuicGateway:
    """UDP QUIC ingress forwarding only to a fixed loopback Latch server."""

    def __init__(self, identity: Identity, target_port: int, *, host="127.0.0.1", port=0, max_streams=64):
        if not 1 <= target_port <= 65535 or max_streams < 1:
            raise ValueError("invalid_gateway_config")
        self.identity, self.target_port = identity, target_port
        self.host, self.port, self.max_streams = host, port, max_streams
        self.ready = threading.Event()
        self.error = None
        self.material = None
        self.loop = None
        self.server = None

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready.wait(15):
            raise TimeoutError("quic_start_timeout")
        if self.error:
            raise RuntimeError("quic_start_failed") from self.error
        return self.port

    def _run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._start())
            self.ready.set()
            self.loop.run_forever()
        except Exception as exc:
            self.error = exc
            self.ready.set()
        finally:
            if self.server:
                self.server.close()
            tasks = asyncio.all_tasks(self.loop)
            for task in tasks:
                task.cancel()
            if tasks:
                self.loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            self.loop.close()
            if self.material:
                self.material.close()

    async def _start(self):
        from aioquic.asyncio import serve
        from aioquic.quic.configuration import QuicConfiguration
        self.material = build_tls_material(self.identity)
        config = QuicConfiguration(is_client=False, alpn_protocols=ALPN, idle_timeout=60,
                                   max_data=1048576, max_stream_data=1048576)
        config.load_cert_chain(str(self.material.cert_path), str(self.material.key_path))
        self.config = config
        self.active = 0

        def incoming(reader, writer):
            asyncio.create_task(self._stream(reader, writer))

        self.server = await serve(self.host, self.port, configuration=config, stream_handler=incoming, retry=True)
        self.port = self.server._transport.get_extra_info("sockname")[1]

    async def _stream(self, reader, writer):
        if self.active >= self.max_streams:
            writer.close()
            return
        self.active += 1
        try:
            local_reader, local_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self.target_port), timeout=5)
            await _pump(reader, writer, local_reader, local_writer)
        except (OSError, asyncio.TimeoutError, ValueError):
            writer.close()
        finally:
            self.active -= 1

    def invite(self, advertise_host: str, ttl=3600):
        if not self.material:
            raise RuntimeError("gateway_not_started")
        return create_invite(self.identity, host=advertise_host, port=self.port, scopes=["transport.quic"],
                             ttl_seconds=ttl, tls_cert=self.material.cert_pem_text())

    def stop(self):
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=5)

    def rotate_tls(self):
        async def rotate():
            material = build_tls_material(self.identity)
            try:
                self.config.load_cert_chain(str(material.cert_path), str(material.key_path))
            except Exception:
                material.close()
                raise
            old, self.material = self.material, material
            old.close()
        asyncio.run_coroutine_threadsafe(rotate(), self.loop).result(timeout=15)


def quic_dialer(descriptor: str, expected_peer_id: str, *, local_proxy_port: int | None = None):
    """Return a synchronous PeerClient dialer. The inner TLS pin is still required."""
    invite = verify_invite(descriptor, required_scope="transport.quic")
    cert = invite.get("tls_cert")
    if invite["peer_id"] != expected_peer_id or not isinstance(cert, str) or peer_id_from_cert_pem(cert) != expected_peer_id:
        raise InviteError("peer_mismatch")
    if local_proxy_port is not None and not 1 <= local_proxy_port <= 65535:
        raise ValueError("invalid_proxy_port")

    def dial(_host: str, _port: int, target: str):
        if target != expected_peer_id:
            raise InviteError("peer_mismatch")
        # Recheck expiry on every dial.
        verify_invite(descriptor, required_scope="transport.quic")
        local, proxy = socket.socketpair()
        ready = threading.Event()
        errors = []

        async def run():
            from aioquic.asyncio import connect
            from aioquic.quic.configuration import QuicConfiguration
            config = QuicConfiguration(is_client=True, alpn_protocols=ALPN, server_name="localhost",
                                       cadata=cert.encode("ascii"), verify_mode=ssl.CERT_REQUIRED,
                                       idle_timeout=60, max_data=1048576, max_stream_data=1048576)
            host, port = (("127.0.0.1", local_proxy_port) if local_proxy_port is not None else
                          (invite["address"]["host"], invite["address"]["port"]))
            async with connect(host, port, configuration=config) as protocol:
                reader, writer = await protocol.create_stream()
                proxy.setblocking(False)
                local_reader, local_writer = await asyncio.open_connection(sock=proxy)
                ready.set()
                await _pump(reader, writer, local_reader, local_writer)

        def worker():
            try:
                asyncio.run(asyncio.wait_for(run(), timeout=3610))
            except Exception as exc:
                errors.append(exc)
                ready.set()
            finally:
                proxy.close()

        threading.Thread(target=worker, daemon=True).start()
        if not ready.wait(12) or errors:
            local.close()
            proxy.close()
            raise InviteError("quic_connect_failed") from (errors[0] if errors else None)
        return local
    return dial


def main(argv=None):
    parser = argparse.ArgumentParser(prog="latch-quic")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--identity", required=True, type=Path)
    serve.add_argument("--target-port", required=True, type=int)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=18794, type=int)
    serve.add_argument("--advertise-host", required=True)
    serve.add_argument("--descriptor-file", required=True, type=Path)
    forward = sub.add_parser("forward")
    forward.add_argument("--descriptor", required=True, type=Path)
    forward.add_argument("--expected-peer-id", required=True)
    forward.add_argument("--port", default=18795, type=int)
    args = parser.parse_args(argv)
    stopped = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    try:
        if args.command == "serve":
            gateway = QuicGateway(Identity.load(args.identity), args.target_port, host=args.host, port=args.port)
            gateway.start()
            try:
                rotation = time.monotonic() + 604800
                while not stopped.is_set():
                    if time.monotonic() >= rotation:
                        gateway.rotate_tls()
                        rotation = time.monotonic() + 604800
                    write_private_file(args.descriptor_file, gateway.invite(args.advertise_host) + "\n")
                    stopped.wait(min(1800, max(0, rotation - time.monotonic())))
            finally:
                gateway.stop()
        else:
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", args.port))
            listener.listen(32)
            listener.settimeout(0.5)
            slots = threading.BoundedSemaphore(32)
            def handle(local):
                remote = None
                try:
                    descriptor = args.descriptor.read_text(encoding="ascii").strip()
                    remote = quic_dialer(descriptor, args.expected_peer_id)("", 0, args.expected_peer_id)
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
                    threading.Thread(target=handle, args=(local,), daemon=True).start()
            finally:
                listener.close()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
