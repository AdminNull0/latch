# Production deployment controls

The production profile adds configuration checks to the peer SDKs and channel.
It does not validate application authorization rules or establish network
availability. Enable it explicitly in deployments after configuring the
required controls.

## Direct peer connections

Python accepts `production=True` on `PeerServer` and `PeerClient`. Node accepts
`production: true` in their options. Servers require TLS, a callable
authorization policy, a persistent revocation database path and subject-bound
invites. Clients require TLS and a valid expected peer ID. Obtain that ID
through an independently authenticated channel.

The authorization callback must check the requested resource and operation
against the authenticated peer. Validate task arguments and filter results in
the application. Test an allowed request and a request for another peer's
resource. Store the revocation database in a private directory and verify
revocation against an already open session.

Node policy decisions are rejected after the monotonic deadline. JavaScript
cannot interrupt a synchronous callback on the event loop. Run blocking or
untrusted policy integrations in separately managed workers or processes and
apply their own resource limits and cancellation.

## Paired channels

After pairing, create `routes.json` and `privacy.json` in the private state
directory. For example, to permit only ntfy:

```json
{"v":1,"routes":["ntfy"]}
```

```json
{"v":1,"allowed_routes":["ntfy"]}
```

Set `LATCH_PRODUCTION=1` in the service environment, or pass
`production=True` to the Python `Channel` constructor or
`production: true` to the Node constructor. The channel requires both files
and rejects custom transports. A route must appear in the local allowlist.
Public ntfy and Iroh infrastructure expose traffic metadata and can deny
service. Review these destinations for the deployment's data classification.

Keep the state directory private and use encrypted storage. Configure the
service manager to restart failed processes. Monitor heartbeat age, queue
depth, expired deliveries, retry exhaustion, route failures and disk space.
Use inbox leases and application idempotency keys for recoverable processing.
Signed ACKs confirm storage and do not confirm application execution.

## Release exercises

1. Run the Docker verification and adversarial suites on the release commit.
2. Exercise the intended transports on independent hosts and networks. Record
   delivery rate, ACK latency and recovery time under packet loss and outages.
3. Test process termination, full disks, unavailable policy services and
   revoked peers. Verify that denied requests never reach handlers.
4. Rehearse key rotation and recovery. After ratchet state loss or rollback,
   abandon the session and establish a fresh authenticated session. Never
   restore an old ratchet snapshot into a live session.
5. Verify release checksums and provenance, retention, backup access and
   incident ownership before publishing or opening network access.

Choose measurable acceptance thresholds for the deployment. Local Docker
results alone cannot establish internet reachability or service guarantees.
