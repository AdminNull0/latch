"""Restart only the listener owned by this supervisor while the channel is active."""
import os
import secrets
import subprocess
import sys
import time
from contextlib import closing
from .process_liveness import process_alive, process_start


def listener_token():
    value = os.environ.get("LATCH_LISTENER_TOKEN", "")
    return value if len(value) == 32 and all(c in "0123456789abcdef" for c in value) else secrets.token_hex(16)


def supervise(channel):
    token = secrets.token_hex(16)
    now = int(time.time())
    with closing(channel.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT token,until,pid,started FROM supervisor").fetchone()
        if previous["until"] > now and (previous["pid"] is None or process_alive(previous["pid"], previous["started"])):
            return
        db.execute("UPDATE supervisor SET token=?,until=?,pid=?,started=?",
                   (token, now + 20, os.getpid(), process_start(os.getpid())))
    child = child_token = None
    started = 0
    try:
        while True:
            now = int(time.time())
            with closing(channel.connect()) as db, db:
                if not db.execute("UPDATE supervisor SET until=? WHERE token=?", (now + 20, token)).rowcount:
                    return
                state = db.execute("SELECT desired,deadline FROM state").fetchone()
                listener = db.execute("SELECT token,until,pid,started FROM listener").fetchone()
                if child is None and listener["token"] and listener["pid"] and not process_alive(listener["pid"], listener["started"]):
                    db.execute("UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?", (listener["token"],))
                    listener = db.execute("SELECT token,until,pid,started FROM listener").fetchone()
                if state["desired"] and state["deadline"] <= now:
                    db.execute("UPDATE state SET desired=0,heartbeat=0 WHERE deadline<=?", (now,))
            if not state["desired"] or state["deadline"] <= now:
                return
            if child is not None and (child.poll() is not None or
                    (now - started > 120 and listener["token"] == child_token and listener["until"] <= now) or
                    (now - started > 20 and listener["token"] != child_token)):
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                with closing(channel.connect()) as db, db:
                    db.execute("UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?", (child_token,))
                child = child_token = None
            if child is None and listener["until"] <= now:
                child_token = secrets.token_hex(16)
                env = os.environ.copy()
                env["LATCH_LISTENER_TOKEN"] = child_token
                child = subprocess.Popen([sys.executable, "-m", "latch.channel", "--state", str(channel.root), "_listen"],
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, env=env)
                started = now
                with closing(channel.connect()) as db, db:
                    db.execute("UPDATE supervisor SET restarts=restarts+CASE WHEN child_pid IS NULL THEN 0 ELSE 1 END,child_pid=? WHERE token=?",
                               (child.pid, token))
            time.sleep(2)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        with closing(channel.connect()) as db, db:
            if child_token:
                db.execute("UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?", (child_token,))
            db.execute("UPDATE supervisor SET token=NULL,until=0,child_pid=NULL,pid=NULL,started=NULL WHERE token=?", (token,))
