import os
import sqlite3
import time

import pytest

from latch.health import check
from latch.process_liveness import process_start


def test_read_only_health_detects_failures(tmp_path):
    path = tmp_path / "channel.sqlite"
    with pytest.raises(sqlite3.Error):
        check(tmp_path)
    assert not path.exists()
    now = int(time.time())
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE state(desired,deadline,heartbeat);
            CREATE TABLE listener(token,until,pid,started);
            CREATE TABLE supervisor(until,pid,started);
            CREATE TABLE outgoing(acked,attempts,kind);
            CREATE TABLE incoming(seen);
        """)
        db.execute("INSERT INTO state VALUES (1,?,?)", (now + 3600, now))
        db.execute("INSERT INTO listener VALUES ('active',?,?,?)",
                   (now + 3600, os.getpid(), process_start(os.getpid())))
        db.execute("INSERT INTO supervisor VALUES (?,?,?)",
                   (now + 3600, os.getpid(), process_start(os.getpid())))
    assert check(tmp_path, min_free_bytes=0)["status"] == "ok"
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO outgoing VALUES (0,12,'typed')")
    result = check(tmp_path, min_free_bytes=0)
    assert result["status"] == "warning"
    assert "delivery_exhausted" in result["warnings"]
    with sqlite3.connect(path) as db:
        db.execute("UPDATE state SET heartbeat=?", (now - 120,))
        db.execute("UPDATE listener SET token=NULL")
    result = check(tmp_path, min_free_bytes=0)
    assert result["status"] == "critical"
    assert {"heartbeat_stale", "listener_down"} <= set(result["critical"])
