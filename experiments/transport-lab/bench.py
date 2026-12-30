"""Real, isolated transport measurements. No application secrets or external services."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time

ROOT = Path("/exchange")
CHUNK = 16 * 1024
LIMIT = CHUNK + 1
MODE = os.environ.get("MODE", "iroh")
BLOCK = bytes(range(256)) * (CHUNK // 256)


def log(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def publish(name, data):
    temp = ROOT / (name + ".tmp")
    temp.write_text(json.dumps(data), encoding="utf-8")
    temp.replace(ROOT / name)


async def wait_file(name):
    async with asyncio.timeout(90):
        while not (ROOT / name).exists():
            await asyncio.sleep(.05)
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


class IrohWire:
    def __init__(self, stream):
        self.sender, self.receiver = stream.send(), stream.recv()

    async def send(self, data):
        if len(data) > LIMIT:
            raise ValueError("frame_too_large")
        await self.sender.write_all(struct.pack("!I", len(data)) + data)

    async def recv(self):
        size = struct.unpack("!I", await self.receiver.read_exact(4))[0]
        if size > LIMIT:
            raise ValueError("frame_too_large")
        return await self.receiver.read_exact(size)


async def iroh_wire(role):
    import iroh
    relay_url = "http://iroh-relay:3340/" if MODE == "iroh-relay" else None
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_minimal(), bind_addr="0.0.0.0:4000", alpns=[b"latch-benchmark/1"],
        relay_mode=iroh.RelayMode.custom_from_urls([relay_url]) if relay_url else iroh.RelayMode.disabled()))
    if relay_url:
        await endpoint.online()
    if role == "receiver":
        addresses = [] if relay_url else [socket.gethostbyname("receiver") + ":4000"]
        publish("iroh.json", {"id": str(endpoint.id()), "addresses": addresses})
        incoming = await endpoint.accept_next()
        accepting = await incoming.accept()
        connection = await accepting.connect()
        stream = await connection.accept_bi()
    else:
        info = await wait_file("iroh.json")
        address = iroh.EndpointAddr(id=iroh.EndpointId.from_string(info["id"]),
                                   relay_url=relay_url, addresses=info["addresses"])
        connection = await endpoint.connect(address, b"latch-benchmark/1")
        stream = await connection.open_bi()
    return IrohWire(stream), (endpoint, connection)


class WebRTCWire:
    def __init__(self, channel):
        self.channel = channel
        self.queue = asyncio.Queue(maxsize=4096)
        self.opened = asyncio.Event()
        self.low = asyncio.Event()
        channel.bufferedAmountLowThreshold = 256 * 1024
        channel.on("open", self.opened.set)
        channel.on("bufferedamountlow", self.low.set)
        channel.on("message", self.queue.put_nowait)
        if channel.readyState == "open":
            self.opened.set()

    async def send(self, data):
        while self.channel.bufferedAmount > 1024 * 1024:
            self.low.clear()
            await self.low.wait()
        self.channel.send(data)

    async def recv(self):
        return await self.queue.get()


async def webrtc_wire(role):
    from aiortc import RTCPeerConnection, RTCConfiguration, RTCSessionDescription, RTCIceServer
    turn = MODE == "webrtc-turn"
    servers = ([RTCIceServer(urls="turn:turn:3478?transport=udp", username="lab",
                            credential=os.environ["TURN_PASSWORD"])] if turn else [])
    pc = RTCPeerConnection(RTCConfiguration(iceServers=servers))

    def local_sdp():
        sdp = pc.localDescription.sdp
        if turn:
            # Restrict the benchmark to relay candidates on both ends.
            connection = pc.sctp.transport.transport._connection
            connection._local_candidates = [c for c in connection._local_candidates if c.type == "relay"]
            if not connection._local_candidates:
                raise RuntimeError("turn_candidate_missing")
            sdp = "\r\n".join(line for line in sdp.split("\r\n")
                              if not line.startswith("a=candidate:") or " typ relay " in line)
        return {"sdp": sdp, "type": pc.localDescription.type}
    if role == "receiver":
        ready = asyncio.get_running_loop().create_future()

        @pc.on("datachannel")
        def on_channel(channel):
            ready.set_result(WebRTCWire(channel))

        offer = await wait_file("offer.json")
        await pc.setRemoteDescription(RTCSessionDescription(**offer))
        await pc.setLocalDescription(await pc.createAnswer())
        publish("answer.json", local_sdp())
        wire = await ready
    else:
        wire = WebRTCWire(pc.createDataChannel("latch-benchmark", ordered=True))
        await pc.setLocalDescription(await pc.createOffer())
        publish("offer.json", local_sdp())
        answer = await wait_file("answer.json")
        await pc.setRemoteDescription(RTCSessionDescription(**answer))
    await wire.opened.wait()
    if turn:
        connection = pc.sctp.transport.transport._connection
        pairs = list(connection._nominated.values())
        if not pairs or any(p.local_candidate.type != "relay" or p.remote_candidate.type != "relay" for p in pairs):
            raise RuntimeError("turn_not_selected")
        log(mode=MODE, role=role, route="relay")
    return wire, pc


class MqttWire:
    def __init__(self, role):
        import paho.mqtt.client as mqtt
        self.loop = asyncio.get_running_loop()
        self.queue = asyncio.Queue(maxsize=4096)
        self.ready = asyncio.Event()
        self.role = role
        self.pending = []
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="lab-" + role)
        self.client.on_connect = self.connected
        self.client.on_subscribe = self.subscribed
        self.client.on_message = self.message

    def connected(self, client, userdata, flags, reason, properties):
        if reason.is_failure:
            return
        client.subscribe("lab/" + self.role, qos=1)

    def subscribed(self, client, userdata, mid, reasons, properties):
        self.loop.call_soon_threadsafe(self.ready.set)

    def message(self, client, userdata, message):
        self.loop.call_soon_threadsafe(self.queue.put_nowait, message.payload)

    async def start(self):
        for attempt in range(30):
            try:
                await asyncio.to_thread(self.client.connect, "broker", 1883, 30)
                break
            except OSError:
                await asyncio.sleep(1)
        else:
            raise TimeoutError("broker_unavailable")
        self.client.loop_start()
        await self.ready.wait()
        publish("mqtt-" + self.role + ".json", {})
        await wait_file("mqtt-" + ("sender" if self.role == "receiver" else "receiver") + ".json")
        return self

    async def send(self, data):
        target = "receiver" if self.role == "sender" else "sender"
        info = self.client.publish("lab/" + target, data, qos=1)
        if info.rc != 0:
            raise RuntimeError("mqtt_publish_failed")
        self.pending.append(info)
        if len(self.pending) >= 64 or data[:1] != b"D":
            pending, self.pending = self.pending, []
            def flush():
                for item in pending:
                    item.wait_for_publish(15)
                    if not item.is_published():
                        raise TimeoutError("mqtt_publish_timeout")
            await asyncio.to_thread(flush)

    async def recv(self):
        return await self.queue.get()


class HybridWire:
    """Exercise an explicit primary-path failure and switch to the broker."""

    def __init__(self, primary, fallback, connection, role):
        self.primary, self.fallback = primary, fallback
        self.connection, self.role = connection, role
        self.switched = False
        self.count = 0

    async def send(self, data):
        if self.role == "sender" and not self.switched:
            if data[:1] == b"H":
                self.count = 0
            if data[:1] == b"D" and self.count >= 524288:
                await self.primary.send(b"S")
                if await self.fallback.recv() != b"S":
                    raise ValueError("switch_ack_missing")
                self.connection.close(0, b"lab_injected_failure")
                self.switched = True
                log(mode="hybrid", event="primary_closed", bytes_before_switch=self.count)
            if data[:1] == b"D":
                self.count += len(data) - 1
        await (self.fallback if self.switched else self.primary).send(data)

    async def recv(self):
        frame = await (self.fallback if self.switched else self.primary).recv()
        if frame == b"S" and self.role == "receiver" and not self.switched:
            self.switched = True
            await self.fallback.send(b"S")
            log(mode="hybrid", event="fallback_active")
            return await self.fallback.recv()
        return frame


async def receive(wire):
    digest = None
    count = 0
    expected = 0
    while True:
        frame = await wire.recv()
        if not frame:
            raise ValueError("empty_frame")
        if frame[:1] == b"H":
            if digest is not None:
                raise ValueError("overlapping_message")
            expected = int(frame[1:])
            if not 0 <= expected <= 104857600:
                raise ValueError("invalid_size")
            digest, count = hashlib.sha256(), 0
        elif frame[:1] == b"D":
            if digest is None:
                raise ValueError("unexpected_data")
            count += len(frame) - 1
            if count > expected:
                raise ValueError("size_exceeded")
            digest.update(frame[1:])
        elif frame == b"E":
            if digest is None or count != expected:
                raise ValueError("size_mismatch")
            await wire.send(b"A" + digest.digest())
            digest = None
        elif frame == b"Q" and digest is None:
            await wire.send(b"Z")
            return
        else:
            raise ValueError("invalid_frame")


async def send(wire, connect_ms):
    sizes = [int(x) for x in os.environ.get("SIZES", "1,1024,131072,1048576,10485760,104857600").split(",")]
    rounds = int(os.environ.get("ROUNDS", "3"))
    if not 1 <= rounds <= 100 or any(not 1 <= n <= 104857600 for n in sizes):
        raise ValueError("invalid_benchmark_config")
    for size in sizes:
        for iteration in range(rounds):
            start = time.perf_counter()
            await wire.send(b"H" + str(size).encode())
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                block = BLOCK[:min(remaining, CHUNK)]
                digest.update(block)
                await wire.send(b"D" + block)
                remaining -= len(block)
            await wire.send(b"E")
            ack = await wire.recv()
            if ack != b"A" + digest.digest():
                raise ValueError("digest_mismatch")
            elapsed = time.perf_counter() - start
            log(mode=MODE, bytes=size, round=iteration + 1, seconds=round(elapsed, 6),
                mib_per_second=round(size / 1048576 / elapsed, 3), connect_ms=connect_ms,
                sha256=digest.hexdigest(), status="verified")
    await wire.send(b"Q")
    if await wire.recv() != b"Z":
        raise ValueError("close_ack_missing")


async def main():
    role = sys.argv[1]
    start = time.perf_counter()
    cleanup = None
    try:
        async with asyncio.timeout(900):
            if MODE in ("iroh", "iroh-relay"):
                wire, cleanup = await iroh_wire(role)
            elif MODE in ("webrtc", "webrtc-turn"):
                wire, cleanup = await webrtc_wire(role)
            elif MODE == "mqtt":
                wire = MqttWire(role)
                cleanup = wire
                await wire.start()
            elif MODE == "hybrid":
                mqtt = MqttWire(role)
                await mqtt.start()
                primary, (endpoint, connection) = await iroh_wire(role)
                cleanup = (endpoint, connection, mqtt)
                wire = HybridWire(primary, mqtt, connection, role)
            else:
                raise ValueError("unknown_mode")
            connect_ms = round((time.perf_counter() - start) * 1000, 3)
            if role == "sender":
                await send(wire, connect_ms)
                log(mode=MODE, role=role, status="completed")
                publish("sender-done.json", {})
                await wait_file("receiver-done.json")
            else:
                await receive(wire)
                log(mode=MODE, role=role, status="completed")
                publish("receiver-done.json", {})
                await wait_file("sender-done.json")
    finally:
        if MODE in ("iroh", "iroh-relay") and cleanup:
            endpoint, connection = cleanup
            connection.close(0, b"done")
            await endpoint.close()
        elif MODE in ("webrtc", "webrtc-turn") and cleanup:
            await cleanup.close()
        elif MODE == "mqtt" and cleanup:
            cleanup.client.disconnect()
            cleanup.client.loop_stop()
        elif MODE == "hybrid" and cleanup:
            endpoint, connection, mqtt = cleanup
            connection.close(0, b"done")
            await endpoint.close()
            mqtt.client.disconnect()
            mqtt.client.loop_stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        log(mode=MODE, status="failed", error=type(exc).__name__, detail=str(exc)[:200])
        raise
