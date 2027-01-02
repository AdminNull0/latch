"""Read-only health check for a running Latch channel."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import time

from .process_liveness import process_alive


def check(state, *, max_heartbeat=60, max_pending=1000, min_free_bytes=64 * 1024 * 1024):
    if max_heartbeat < 1 or max_pending < 1 or min_free_bytes < 0:
        raise ValueError("invalid health thresholds")
    root = Path(state).resolve()
    now = int(time.time())
    # Do not create or modify channel state when monitoring a stopped service.
    uri = (root / "channel.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT desired,deadline,heartbeat FROM state").fetchone()
        listener = db.execute("SELECT token,until,pid,started FROM listener").fetchone()
        supervisor = db.execute("SELECT until,pid,started FROM supervisor").fetchone()
        pending = db.execute("SELECT COUNT(*) FROM outgoing WHERE acked=0").fetchone()[0]
        exhausted = db.execute(
            "SELECT COUNT(*) FROM outgoing WHERE acked=0 AND attempts>=12 AND kind NOT IN ('open','close')"
        ).fetchone()[0]
        control_exhausted = db.execute(
            "SELECT COUNT(*) FROM outgoing WHERE acked=0 AND attempts>=12 AND kind IN ('open','close')"
        ).fetchone()[0]
        unread = db.execute("SELECT COUNT(*) FROM incoming WHERE seen=0").fetchone()[0]
    age = max(0, now - row["heartbeat"]) if row["heartbeat"] else None
    listener_alive = bool(listener["token"] and listener["until"] > now and
                          process_alive(listener["pid"], listener["started"]))
    supervisor_alive = bool(supervisor["until"] > now and
                            process_alive(supervisor["pid"], supervisor["started"]))
    free = shutil.disk_usage(root).free
    critical, warnings = [], []
    if row["desired"] != 1 or row["deadline"] <= now:
        critical.append("channel_not_open")
    if age is None or age > max_heartbeat:
        critical.append("heartbeat_stale")
    if not listener_alive:
        critical.append("listener_down")
    if not supervisor_alive:
        critical.append("supervisor_down")
    if free < min_free_bytes:
        critical.append("disk_low")
    if pending >= max_pending:
        warnings.append("queue_high")
    if exhausted:
        warnings.append("delivery_exhausted")
    if control_exhausted:
        warnings.append("control_exhausted")
    return {"status": "critical" if critical else "warning" if warnings else "ok",
            "critical": critical, "warnings": warnings, "heartbeat_age_seconds": age,
            "listener_alive": listener_alive, "supervisor_alive": supervisor_alive,
            "pending": pending, "exhausted": exhausted, "control_exhausted": control_exhausted,
            "unread": unread, "disk_free_bytes": free}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True)
    parser.add_argument("--max-heartbeat", type=int, default=60)
    parser.add_argument("--max-pending", type=int, default=1000)
    parser.add_argument("--min-free-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--quiet-ok", action="store_true")
    parser.add_argument("--liveness", action="store_true", help="return success for queue warnings")
    args = parser.parse_args()
    try:
        result = check(args.state, max_heartbeat=args.max_heartbeat, max_pending=args.max_pending,
                       min_free_bytes=args.min_free_bytes)
    except (OSError, ValueError, sqlite3.Error, TypeError, KeyError):
        print(json.dumps({"status": "critical", "critical": ["state_unavailable"]}))
        return 2
    if not args.quiet_ok or result["status"] != "ok":
        print(json.dumps(result, separators=(",", ":")))
    if args.liveness and result["status"] == "warning":
        return 0
    return {"ok": 0, "warning": 1, "critical": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
