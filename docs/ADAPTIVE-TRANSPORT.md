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
advertises an endpoint bound to the pinned signing key. Dialers use ephemeral
Iroh endpoints, and the recipient authenticates the Latch envelope against
the pinned descriptor. No public inbound port is required by Latch, although
network policy can still prevent connectivity. ntfy uses the existing
`ntfy.sh` topic and HTTPS transport. The public services can observe network
metadata and availability, quotas and retention are outside Latch's control.
Only enable routes acceptable for the data being sent.

The router persists per-message route attempts and per-direction cooldowns.
After two attempts it rotates the preferred route. A network failure can
immediately try the next authorized route. HTTP 429 observes a numeric
`Retry-After` or a one-hour default. Authentication and TLS verification
failures do not authorize a fallback. The channel keeps the same encrypted
envelope on retries. Iroh stores verified envelopes before its transport
acknowledgement. Only a signed Latch acknowledgement marks channel delivery
complete. Repeated envelopes are deduplicated by message ID.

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
