"""Temporary Quick Tunnel to a capability-protected synthetic endpoint only."""
import hashlib
import http.server
import json
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.request
from http_guard import BoundedServer, Guard, signed_header

KEY = secrets.token_bytes(32)
GUARD = Guard(KEY)
DATA = bytes(range(256)) * 4096
URL = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def report(**fields):
    print(json.dumps({"mode": "cloudflare-quick", **fields}, sort_keys=True), flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if not GUARD.authorize(self.path, self.headers.get("X-Probe-Auth", "")):
            self.send_error(403)
            return
        if self.path not in ("/1024", "/131072", "/1048576"):
            self.send_error(404)
            return
        size = int(self.path[1:])
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(DATA[:size])


def main():
    server = BoundedServer(("127.0.0.1", 18766), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    process = subprocess.Popen(["cloudflared", "tunnel", "--no-autoupdate", "--url",
                                "http://127.0.0.1:18766"], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)

    def read_output():
        global URL
        for line in process.stdout:
            match = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line)
            if match:
                URL = match.group(0)

    threading.Thread(target=read_output, daemon=True).start()
    try:
        for _ in range(90):
            if process.poll() is not None:
                raise RuntimeError("cloudflared_exited")
            if URL:
                break
            time.sleep(1)
        else:
            raise TimeoutError("tunnel_start")
        opener = urllib.request.build_opener(NoRedirect())
        for size in (1024, 131072, 1048576):
            path = "/" + str(size)
            request = urllib.request.Request(URL + path, headers={"X-Probe-Auth": signed_header(KEY, path)})
            start = time.perf_counter()
            with opener.open(request, timeout=45) as response:
                received = response.read(size + 1)
            if received != DATA[:size]:
                raise ValueError("digest_mismatch")
            report(status="verified", bytes=size, seconds=round(time.perf_counter()-start, 4),
                   sha256=hashlib.sha256(received).hexdigest())
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        server.shutdown()


try:
    main()
except Exception as exc:
    # Error messages may contain the ephemeral public URL.
    report(status="failed", error=type(exc).__name__)
    raise SystemExit(1)
