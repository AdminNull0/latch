"""WebRTC with public STUN and encrypted ntfy signaling. No TURN or local broker."""
import asyncio
import base64
import json
import os
import sys
import time
import urllib.request
import urllib.error

from aiortc import RTCPeerConnection, RTCConfiguration, RTCIceServer, RTCSessionDescription
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import bench

ROLE = sys.argv[1]
TOPIC = os.environ["PROBE_TOPIC"]
CIPHER = AESGCM(bytes.fromhex(os.environ["PROBE_KEY"]))
BASE = "https://ntfy.sh/" + TOPIC
bench.MODE = "webrtc-public-stun-ntfy"


def post(kind, description):
    data = json.dumps({"kind": kind, "sdp": description.sdp, "type": description.type}).encode()
    nonce = os.urandom(12)
    body = base64.b64encode(nonce + CIPHER.encrypt(nonce, data, TOPIC.encode()))
    if len(body) > 4096:
        raise ValueError("signaling_payload_limit")
    req = urllib.request.Request(BASE, data=body, method="POST")
    with urllib.request.urlopen(req, timeout=20) as response:
        response.read()


def poll(kind):
    with urllib.request.urlopen(BASE + "/json?poll=1&since=all", timeout=20) as response:
        lines = response.read().decode().splitlines()
    for line in lines:
        event = json.loads(line)
        if event.get("event") != "message":
            continue
        try:
            sealed = base64.b64decode(event["message"], validate=True)
            data = json.loads(CIPHER.decrypt(sealed[:12], sealed[12:], TOPIC.encode()))
        except Exception:
            continue
        if data.get("kind") == kind:
            return RTCSessionDescription(sdp=data["sdp"], type=data["type"])
    return None


async def wait_description(kind):
    for _ in range(25):
        desc = await asyncio.to_thread(poll, kind)
        if desc:
            return desc
        await asyncio.sleep(2)
    raise TimeoutError("signaling_timeout")


async def main():
    start = time.perf_counter()
    pc = RTCPeerConnection(RTCConfiguration(iceServers=[RTCIceServer(urls="stun:stun.cloudflare.com:3478")]))
    try:
        async with asyncio.timeout(150):
            if ROLE == "receiver":
                ready = asyncio.get_running_loop().create_future()

                @pc.on("datachannel")
                def on_channel(channel):
                    ready.set_result(bench.WebRTCWire(channel))

                await pc.setRemoteDescription(await wait_description("offer"))
                await pc.setLocalDescription(await pc.createAnswer())
                await asyncio.to_thread(post, "answer", pc.localDescription)
                wire = await ready
            else:
                wire = bench.WebRTCWire(pc.createDataChannel("latch-probe", ordered=True))
                await pc.setLocalDescription(await pc.createOffer())
                await asyncio.to_thread(post, "offer", pc.localDescription)
                await pc.setRemoteDescription(await wait_description("answer"))
            await wire.opened.wait()
            if ROLE == "sender":
                await bench.send(wire, round((time.perf_counter()-start)*1000, 3))
                await asyncio.sleep(2)
            else:
                await bench.receive(wire)
                await asyncio.sleep(3)
            bench.log(mode=bench.MODE, role=ROLE, status="completed")
    finally:
        await pc.close()


try:
    asyncio.run(main())
except Exception as exc:
    fields = {"http_status": exc.code} if isinstance(exc, urllib.error.HTTPError) else {}
    bench.log(mode=bench.MODE, role=ROLE, status="failed", error=type(exc).__name__, **fields)
    raise SystemExit(1)
