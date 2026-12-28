"""Bounded DHT publication window with per-item pacing and checkpoints."""
from collections import deque
import time

import libtorrent as lt
from chunked import digest
from peer import atomic_json, read, require


def publish_window(ses, items, checkpoint, *, interval=2.5, window=4, fresh=False):
    require(0 <= interval <= 10 and 1 <= window <= 4, "invalid publication limits")
    saved = read(checkpoint) if checkpoint and checkpoint.exists() and not fresh else {}
    require(isinstance(saved, dict), "invalid publication checkpoint")
    now = time.time()
    saved = {key: stamp for key, stamp in saved.items() if key in items and type(stamp) in (int, float)
             and 0 <= now - stamp < 900}
    queue = deque(key for key in items if key not in saved)
    active = {}
    attempts = {}
    next_send = time.monotonic()

    def retry(key):
        active.pop(key, None)
        require(attempts[key] < 3, "DHT publication incomplete")
        queue.append(key)

    while queue or active:
        for alert in ses.pop_alerts():
            if not isinstance(alert, lt.dht_put_alert):
                continue
            key = str(alert.target)
            if key not in active:
                continue
            if alert.num_success > 0:
                active.pop(key)
                saved[key] = time.time()
                if checkpoint:
                    atomic_json(checkpoint, saved)
            else:
                retry(key)
        now = time.monotonic()
        for key, expires in list(active.items()):
            if now >= expires:
                retry(key)
        if queue and len(active) < window and now >= next_send:
            key = queue.popleft()
            value = items[key]
            require(digest(value) == key and len(lt.bencode(value)) <= 1000, "invalid local item")
            require(str(ses.dht_put_immutable_item(value)) == key, "unexpected item hash")
            attempts[key] = attempts.get(key, 0) + 1
            active[key] = now + 60
            next_send = now + interval
        else:
            time.sleep(0.05)
