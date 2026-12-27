# What counts as a valid Latch test

## Local Docker verification

```bash
docker build -f docker/Dockerfile.verify -t latch-local-verify:dev .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges latch-local-verify:dev
```

The image runs Python and Node suites, negative authorization tests,
cross-language TLS tests and demos. The container has no external network
access during verification. Dependency installation occurs during the build.
The Node SQLite store uses the built-in `node:sqlite` module available in
Node 22.13 and later.

The optional ICE integration requires an isolated Docker bridge and is run
separately. The regular network-disabled suite skips this one test.

```powershell
$network = "latch-ice-" + [guid]::NewGuid().ToString("N")
docker network create --internal $network
try {
  docker run --rm --network $network --cap-drop ALL --security-opt no-new-privileges -e LATCH_ICE_TEST=1 latch-local-verify:dev python -m pytest -q packages/python/tests/test_ice.py
} finally { docker network rm $network }
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges latch-local-verify:dev python docker/stress.py --seconds 10 --workers 16
```

The optional mailbox image can also be checked with a read-only filesystem
and an unprivileged user.

```bash
docker build -f docker/Dockerfile.mailbox -t latch-mailbox:dev .
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,mode=1777 \
  --tmpfs /data:rw,uid=10001,gid=10001,mode=0700 \
  --entrypoint python latch-mailbox:dev - < docker/mailbox_smoke.py
```

## Two containers with internet only (same Docker host)

**Valid for (protocol / integration):**

- Two processes that do not share a filesystem or PID namespace
- Invite create → verify → TCP connect → task.request → task.result
- Regression of identity / framing / handshake logic
- Optional: outbound HTTPS from each container (dependency installs, STUN *client* probes)

**Not valid for (Fase 2 / “internet real” claims):**

- Hole-punching success rates
- Distinct NATs / CGNAT behavior
- “Two machines on different networks”

On a typical Docker bridge, both containers share the **same host outbound IP**. STUN often returns the same public address for both. Hairpin NAT and UDP behavior are synthetic. Label results as **`container-bridge`**, never as **`two-machine internet`**.

## Valid progression

| Tier | Setup | What you may claim |
|---|---|---|
| L0 | Two processes on localhost | Local demo / unit+integration |
| L1 | Two containers, one host, bridge/network | Isolated peers, protocol works across containers |
| L2 | Two hosts/VPS (or laptop + VPS), UDP open | Real DHT/STUN/hole-punching measurements |

Latch CI and Day-1 demos target **L0 + L1**. Real NAT acceptance requires **L2**.
