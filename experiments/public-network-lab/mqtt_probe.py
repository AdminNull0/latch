"""Accountless MQTT TLS probe using the Eclipse public test broker."""
import hashlib
import json
import os
import queue
import secrets
import ssl
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import paho.mqtt.client as mqtt

TOPIC = "latch-probe/" + secrets.token_hex(24)
CIPHER = AESGCM(os.urandom(32))


def report(**fields):
    print(json.dumps({"mode": "mqtt-public", **fields}, sort_keys=True), flush=True)


def seal(data):
    nonce = os.urandom(12)
    return nonce + CIPHER.encrypt(nonce, data, TOPIC.encode())


def unseal(data):
    return CIPHER.decrypt(data[:12], data[12:], TOPIC.encode())


class Peer:
    def __init__(self, suffix):
        self.ready = threading.Event()
        self.messages = queue.Queue(maxsize=32)
        self.error = None
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="latch-" + secrets.token_hex(8))
        self.client.tls_set_context(ssl.create_default_context())
        self.client.on_connect = lambda c, u, f, reason, p: c.subscribe(TOPIC + "/" + suffix, qos=1) if not reason.is_failure else self.fail(str(reason))
        self.client.on_subscribe = lambda *_: self.ready.set()
        self.client.on_message = lambda c, u, message: self.messages.put_nowait(message.payload)
        self.client.connect("test.mosquitto.org", 8886, 30)
        self.client.loop_start()
        if not self.ready.wait(25):
            raise TimeoutError("mqtt_subscribe")
        if self.error:
            raise RuntimeError("mqtt_connect")

    def fail(self, error):
        self.error = error
        self.ready.set()

    def send(self, suffix, data):
        info = self.client.publish(TOPIC + "/" + suffix, seal(data), qos=1)
        info.wait_for_publish(timeout=20)
        if not info.is_published():
            raise TimeoutError("mqtt_publish")

    def recv(self):
        return unseal(self.messages.get(timeout=30))

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


def main():
    a = b = None
    try:
        a, b = Peer("a"), Peer("b")
        for size in (1024, 131072):
            data = (bytes(range(256)) * ((size + 255) // 256))[:size]
            start = time.perf_counter()
            a.send("b", data)
            received = b.recv()
            b.send("a", hashlib.sha256(received).digest())
            if received != data or a.recv() != hashlib.sha256(data).digest():
                raise ValueError("digest_mismatch")
            report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4),
                   sha256=hashlib.sha256(data).hexdigest())
    finally:
        for peer in (a, b):
            if peer:
                peer.close()


try:
    main()
except Exception as exc:
    report(status="failed", error=type(exc).__name__, detail=str(exc)[:80])
    raise SystemExit(1)
