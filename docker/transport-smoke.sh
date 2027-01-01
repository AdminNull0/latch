#!/bin/sh
set -eu

# Loopback-only test server. High limits prevent polling tests from exhausting
# ntfy's default per-visitor request bucket during the test run.
ntfy serve --listen-http 127.0.0.1:8080 --cache-file /tmp/latch-test-ntfy.sqlite \
  --visitor-request-limit-burst 100000 --visitor-message-daily-limit 100000 \
  > /tmp/latch-test-ntfy.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
python - <<'PY'
import time
import urllib.request

for _ in range(100):
    try:
        urllib.request.urlopen('http://127.0.0.1:8080/v1/health', timeout=1).close()
        break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit('ntfy did not start')
PY
LATCH_TEST_NTFY=1 python -m pytest -q -p no:cacheprovider \
  packages/python/tests/test_channel.py packages/python/tests/test_channel_node.py \
  packages/python/tests/test_adaptive_concurrency.py packages/python/tests/test_adaptive.py \
  packages/python/tests/test_ratchet.py
