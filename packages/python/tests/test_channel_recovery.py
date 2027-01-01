"""Local process leases and explicit recovery of exhausted signed envelopes."""
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from latch.channel import Channel, pair, setup
from latch.process_liveness import process_alive, process_start
from latch.secure_mail import seal


def paired(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first = setup(a, "A")
    second = setup(b, "B", first, first["descriptor"]["peer_id"])
    pair(a, second, second["descriptor"]["peer_id"])
    return Channel(a)


def test_dead_process_leases_are_not_reported_alive(tmp_path):
    c = paired(tmp_path)
    assert process_alive(os.getpid())
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    assert not process_alive(dead.pid)
    with closing(c.connect()) as db, db:
        until = int(time.time()) + 120
        db.execute("UPDATE listener SET token='old',until=?,pid=?", (until, dead.pid))
        db.execute("UPDATE supervisor SET token='old',until=?,pid=?", (until, dead.pid))
    status = c.status()
    assert not status["listener_alive"] and not status["supervisor_alive"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux process start identity")
def test_reused_pid_is_not_a_live_lease(tmp_path):
    c = paired(tmp_path)
    assert process_start(os.getpid()) and process_alive(os.getpid(), process_start(os.getpid()))
    with closing(c.connect()) as db, db:
        until = int(time.time()) + 120
        db.execute("UPDATE listener SET token='old',until=?,pid=?,started='linux:old:0'", (until, os.getpid()))
        db.execute("UPDATE supervisor SET token='old',until=?,pid=?,started='linux:old:0'", (until, os.getpid()))
    assert not c.status()["listener_alive"] and not c.status()["supervisor_alive"]


def test_retry_preserves_envelope_and_is_bounded(tmp_path):
    c = paired(tmp_path)
    c.start(120)
    with closing(c.connect()) as db, db:
        mid = c._queue(db, "typed", {"type": "latch.message.v1", "body": {"text": "test"}})
        original = db.execute("SELECT envelope FROM outgoing WHERE id=?", (mid,)).fetchone()[0]
        db.execute("UPDATE outgoing SET attempts=12 WHERE id=?", (mid,))
    assert c.retry(mid)["manual_retries"] == 1
    with pytest.raises(ValueError):
        c.retry(mid)
    with closing(c.connect()) as db, db:
        row = db.execute("SELECT envelope,attempts FROM outgoing WHERE id=?", (mid,)).fetchone()
        assert row["envelope"] == original and row["attempts"] == 0
        db.execute("UPDATE outgoing SET attempts=12 WHERE id=?", (mid,))
    # The Node CLI can recover the same Python-created envelope.
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    output = subprocess.check_output(["node", str(cli), "--state", str(c.root), "retry", mid], text=True)
    assert json.loads(output)["manual_retries"] == 2
    with closing(c.connect()) as db, db:
        db.execute("UPDATE outgoing SET attempts=12 WHERE id=?", (mid,))
    assert c.retry(mid)["manual_retries"] == 3
    with closing(c.connect()) as db, db:
        db.execute("UPDATE outgoing SET attempts=12 WHERE id=?", (mid,))
    with pytest.raises(ValueError):
        c.retry(mid)


def test_retry_rejects_expired_or_cancelled_envelopes(tmp_path):
    c = paired(tmp_path)
    c.start(120)
    expired = seal(c.identity, c.peer, c.peer["peer_id"], "expired", now=int(time.time()) - 86401)
    with closing(c.connect()) as db, db:
        db.execute("INSERT INTO outgoing(id,envelope,due,attempts) VALUES(?,?,?,12)",
                   (expired["id"], json.dumps(expired), int(time.time())))
    with pytest.raises(ValueError):
        c.retry(expired["id"])
    c.stop()
    with pytest.raises(ValueError):
        c.retry(expired["id"])


@pytest.mark.skipif(os.name != "posix", reason="Docker POSIX process recovery")
@pytest.mark.parametrize("runtime", ["python", "node"])
def test_supervisor_reclaims_dead_process_leases(tmp_path, runtime):
    c = paired(tmp_path)
    c.start(180)
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    command = ([sys.executable, "-m", "latch.channel", "--state", str(c.root), "_supervise"]
               if runtime == "python" else ["node", str(cli), "--state", str(c.root), "_supervise"])
    def launch():
        return subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def wait_for_child(supervisor):
        end = time.monotonic() + 20
        while time.monotonic() < end and supervisor.poll() is None:
            with closing(c.connect()) as db:
                s = db.execute("SELECT pid,child_pid FROM supervisor").fetchone()
                l = db.execute("SELECT pid,started FROM listener").fetchone()
                if (s["pid"] == supervisor.pid and l["pid"] and l["pid"] != supervisor.pid
                        and l["pid"] == s["child_pid"] and process_alive(l["pid"], l["started"])):
                    return l["pid"]
            time.sleep(0.2)
        pytest.fail("supervisor did not acquire the stale leases")
    first = launch()
    second = None
    child = None
    try:
        child = wait_for_child(first)
        old_start = process_start(child)
        first.kill()
        first.wait(timeout=5)
        os.kill(child, signal.SIGKILL)
        end = time.monotonic() + 5
        while process_alive(child) and time.monotonic() < end:
            time.sleep(0.1)
        assert not c.status()["listener_alive"]
        second = launch()
        new_child = wait_for_child(second)
        assert (new_child, process_start(new_child)) != (child, old_start)
        assert c.status()["supervisor_alive"]
    finally:
        c.stop()
        for proc in (first, second):
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


@pytest.mark.skipif(os.name != "posix", reason="Docker POSIX service shutdown")
@pytest.mark.parametrize("runtime", ["python", "node"])
def test_foreground_service_preserves_session_on_shutdown(tmp_path, runtime):
    c = paired(tmp_path)
    cli = Path(__file__).resolve().parents[2] / "node/src/channel-cli.js"
    command = ([sys.executable, "-m", "latch.channel", "--state", str(c.root)]
               if runtime == "python" else ["node", str(cli), "--state", str(c.root)])
    assert subprocess.run(command + ["server", "run"], timeout=15, capture_output=True).returncode == 0
    assert c.status()["state"] == "closed"
    if sys.platform.startswith("linux"):
        c.start(180)
        with closing(c.connect()) as db, db:
            until = int(time.time()) + 120
            db.execute("UPDATE listener SET token='old',until=?,pid=?,started='linux:old:0'", (until, os.getpid()))
            db.execute("UPDATE supervisor SET token='old',until=?,pid=?,started='linux:old:0'", (until, os.getpid()))
    service = subprocess.Popen(command + ["server", "run", "--open", "--seconds", "180"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic() + 20
        while time.monotonic() < end and service.poll() is None:
            if c.status()["listener_alive"]:
                break
            time.sleep(0.2)
        assert c.status()["supervisor_alive"] and c.status()["listener_alive"]
        service.terminate()
        assert service.wait(timeout=15) == 0
        status = c.status()
        assert status["state"] == "open" and not status["supervisor_alive"] and not status["listener_alive"]
        assert status["pending"] > 0
    finally:
        if service.poll() is None:
            service.kill()
            service.wait()
        c.stop()
