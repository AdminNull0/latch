"""Access an ephemeral onion endpoint through the public Tor network."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import threading
import time
from http_guard import BoundedServer, Guard, signed_header

ROOT = Path("/tmp/latch-tor")
ROOT.mkdir(mode=0o700)
for name in ("data", "onion"):
    (ROOT / name).mkdir(mode=0o700)
KEY = secrets.token_bytes(32)
GUARD = Guard(KEY)
PAYLOAD = bytes(range(256)) * 4096


def report(**fields):
    print(json.dumps({"mode": "tor-onion-public", **fields}, sort_keys=True), flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if not GUARD.authorize(self.path, self.headers.get("X-Probe-Auth", "")):
            self.send_error(403)
            return
        try:
            size = int(self.path.removeprefix("/"))
            if size not in (1024, 131072, 1048576):
                raise ValueError()
        except ValueError:
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(PAYLOAD[:size])


def main():
    server = BoundedServer(("127.0.0.1", 18765), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    config = ROOT / "torrc"
    config.write_text(f"DataDirectory {ROOT}/data\nSocksPort 127.0.0.1:19050\n"
                      f"HiddenServiceDir {ROOT}/onion\nHiddenServicePort 80 127.0.0.1:18765\n"
                      "Log notice stdout\n", encoding="utf-8")
    with (ROOT / "tor.log").open("w+") as log:
        process = subprocess.Popen(["tor", "-f", str(config)], stdout=log, stderr=subprocess.STDOUT)
        try:
            start = time.perf_counter()
            for _ in range(150):
                if process.poll() is not None:
                    raise RuntimeError("tor_exited")
                log.seek(0)
                if "Bootstrapped 100%" in log.read() and (ROOT / "onion/hostname").exists():
                    break
                time.sleep(1)
            else:
                raise TimeoutError("tor_bootstrap")
            host = (ROOT / "onion/hostname").read_text().strip()
            report(phase="connected", seconds=round(time.perf_counter()-start, 4))
            for size in (1024, 131072, 1048576):
                start = time.perf_counter()
                # Pass the short-lived capability via stdin instead of process arguments.
                auth = signed_header(KEY, f"/{size}")
                conf = f'header = "X-Probe-Auth: {auth}"\nurl = "http://{host}/{size}"\n'
                result = subprocess.run(["curl", "--silent", "--fail", "--max-time", "60",
                                         "--socks5-hostname", "127.0.0.1:19050", "--config", "-"],
                                        input=conf.encode(), capture_output=True, timeout=65, check=True)
                if result.stdout != PAYLOAD[:size]:
                    raise ValueError("digest_mismatch")
                report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4),
                       sha256=hashlib.sha256(result.stdout).hexdigest())
        finally:
            process.terminate()
            process.wait(timeout=10)
            server.shutdown()


try:
    main()
except Exception as exc:
    report(status="failed", error=type(exc).__name__, detail=str(exc)[:100])
    raise SystemExit(1)
