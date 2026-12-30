# Adaptive channel transport

Latch can opt into an ordered, local allowlist of Iroh and ntfy. The default
channel remains ntfy when no `routes.json` exists. Both peers must enable a
compatible route. Pairing and peer pins remain unchanged.

## Enable after pairing

Install the Python SDK with the Iroh extra in the environment used by the
channel. From a checkout, use the following commands.

```sh
python -m pip install "./packages/python[iroh,secure-mail]"
latch-routes configure /path/to/channel-state --routes iroh,ntfy
latch-routes status /path/to/channel-state
```

Close the channel before configuring it. Configuration is created only once.
To change the list, close the channel, remove only `routes.json`, and run
`configure` again. Keep the state directory private and retain its keys,
peer pin and databases. Use `--routes iroh` for Iroh only or
`--routes ntfy` for ntfy only. The order is the local preference.

The Python channel and Node channel detect this file automatically. Node uses
the installed Python SDK as an optional bridge for adaptive mode. Set
`LATCH_PYTHON` to the Python executable in that environment if it is not
`python` on Windows or `python3` elsewhere. The default Node ntfy mode
does not require Python. A running channel owns the Iroh listener and closes
it when stopped. Both peers must keep their channel listeners running.

## Delivery and failure behavior

Iroh uses its public n0 discovery and relay infrastructure. Its listener
advertises an endpoint bound to the pinned signing key. Running channels reuse
that endpoint for outgoing traffic. Standalone sends use an ephemeral endpoint.
The recipient authenticates the Latch envelope against
the pinned descriptor. No public inbound port is required by Latch, although
network policy can still prevent connectivity. ntfy uses the existing
`ntfy.sh` topic and HTTPS transport. The public services can observe network
metadata and availability, quotas and retention are outside Latch's control.
Only enable routes acceptable for the data being sent.

When ID lookup fails, the bridge can try the fixed n0 public relay hosts
documented by Iroh. It caches a successful relay for the pinned peer. Iroh
still authenticates the endpoint ID and Latch verifies the signed envelope.
The first failed lookup can disclose connection metadata to several n0
relays. [Iroh describes its public relays as intended for development and
testing](https://docs.iroh.computer/add-a-relay). Their use does not establish
a production availability guarantee.

The router persists per-message route attempts and per-direction cooldowns.
After two attempts it rotates the preferred route. A running Iroh listener
reuses its endpoint for outgoing messages. With ntfy enabled, the router
waits up to eight seconds before trying the fallback. A slow Iroh send may
finish later, and the receiver deduplicates the shared signed ID.
Iroh-only sends may wait up to 25 seconds. Without a running listener, the standalone send process is limited
to twelve seconds by the router. A network failure immediately tries the
next authorized route.
HTTP 429 observes a numeric
`Retry-After` or a one-hour default. Authentication and TLS verification
failures do not authorize a fallback. The channel keeps the same encrypted
envelope on retries. Iroh stores verified envelopes before its transport
acknowledgement. Only a signed Latch acknowledgement marks channel delivery
complete. Repeated envelopes are deduplicated by message ID.

Inspect transport attempts with `latch-routes metrics STATE`. An
`accepted` attempt means the transport accepted the envelope, and channel
status remains the authority for signed delivery acknowledgements. The
metrics journal retains the latest 10,000 attempts without message content.
The metrics output also lists recently verified incoming message IDs and
their observed transport routes.
The channel interleaves control and data batches and coalesces repeated
acknowledgements. A CLI-opened channel runs a local supervisor that restarts
its listener after a crash while the session remains active. Check
`supervisor_alive` and `listener_restarts` in channel status. If the host
terminates the entire process tree, use the host's service manager or a
container restart policy. SDK callers running `Channel.run` directly own
their process lifecycle.

Status checks recorded local process IDs as well as leases and reports
`heartbeat_age_seconds`. A supervisor can reclaim a dead process's lease.
These checks are best effort and assume the state directory and processes
share a PID namespace. On Linux the boot ID and process start time also
distinguish reused PIDs. Other platforms or restricted procfs access can make
that distinction inconclusive. Restart older listeners after upgrading to
populate the process IDs. Keep checking heartbeat age during long operations.

## Foreground service

Use `latch-channel --state STATE server run` with a service manager or
container as the foreground process. It resumes an open or closing session and exits
when the session closes or expires. Use `server run --open --seconds 7200`
to explicitly open a closed session on startup. SIGTERM and SIGINT stop the
supervisor and its listener without cancelling the session or queued messages.
The next service start can resume them while the session and envelopes remain
valid. An external manager must restart the service if the whole process tree
is killed. A sandbox that cannot run background processes still needs an
external host integration.

Build the optional container with
`docker build -f docker/Dockerfile.channel -t latch-channel:local .`.
Mount an already paired private state directory at `/state/channel`, writable
by UID 10001. Do not share it between running containers. The image runs
`server run` in the foreground and needs no published ports. For example
use Docker's `--restart on-failure:5`, `--read-only` and a writable
`/tmp` tmpfs. Pass `--open --seconds 7200` after the image name only
when opening a session is intended. Clean session closure exits successfully.

For Linux hosts, `deploy/systemd/latch-channel.service` provides a foreground
service example. Create the `latch` system user, install the SDK in the
specified virtual environment, and prepare the paired private state under
`/var/lib/latch/channel` before enabling it. Adjust the executable path to
the installation. A closed or expired session exits successfully, so open
the channel explicitly before starting the service. A host service manager
must be configured to keep the process alive. Other hosts can run the same
foreground command under their own service manager.

After the automatic attempt budget is exhausted, an operator can run
`latch-channel --state STATE retry MESSAGE_ID` to retry the same signed
envelope. This requires an active session and an unexpired, unacknowledged
envelope for the pinned peer. Up to three manual retry cycles are allowed.
The ID and expiry do not change, so receiver deduplication remains effective.
Expired or cancelled envelopes cannot be retried.

This is an opt-in transport for bounded channel messages, currently 4 KiB
encoded. It does not automatically stream large files or migrate partial
byte ranges between transports. Delivery can still exhaust the channel's
retry budget. Inspect channel status and `latch-routes status` when a peer
is unavailable. Public discovery and relays have no availability guarantee.

## Docker verification

```sh
docker build -f docker/Dockerfile.adaptive-test -t latch-adaptive-test:local .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges latch-adaptive-test:local
docker run --rm --cap-drop ALL --security-opt no-new-privileges -e LATCH_PUBLIC_IROH=1 latch-adaptive-test:local python -m pytest -q -s -p no:cacheprovider packages/python/tests/test_adaptive_node_public.py
```

The public test uses synthetic identities and messages and contacts public
Iroh infrastructure. A single Docker host cannot establish reliability
across independent networks. Run a paired test with a separately hosted
agent before relying on it for production traffic.

## Prolonged fault tests

Build the isolated test image and run it with no published ports.

```sh
docker build -f docker/Dockerfile.adaptive-soak -t latch-adaptive-soak:local .
docker run --rm --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  latch-adaptive-soak:local --rounds 2 --phase-seconds 60 \
  --interval 30 --drain-seconds 240 --require-iroh

docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  latch-adaptive-soak:local --rounds 1 --phase-seconds 15 \
  --interval 15 --drain-seconds 180
```

The first command uses public Iroh relays and local ntfy. The second has
loopback only and verifies recovery through local ntfy when public discovery
is unavailable. Both use fresh synthetic identities. The test pauses the Iroh
bridge, stops ntfy, stops both, and restarts a channel process. It reports
per-phase signed ACK latency, route attempts, delivery counts and duplicates.
The test fails if messages remain unacknowledged after the drain window.
`--require-iroh` also requires a workload message accepted by Iroh.
The local ntfy binary is a pinned container image used only for testing.
These tests do not measure public ntfy quotas, independent networks,
long-term relay availability, or operation when the entire host is offline.
