# Optional transports and shared policy

The base SDK works over pinned TLS 1.3. The optional Python services below
are self-hosted and require no hosted account. Node can use the same relay
and QUIC transports through a loopback forwarder. The inner Latch session
still authenticates the target and the subject.

Install the Python extras with `pip install 'latch-sdk[quic,ice]'` when
deploying the package. For repository verification, use the Docker image
described in [testing](testing.md).

Build the unprivileged service image with
`docker build -f docker/Dockerfile.services -t latch-services:dev .`.
Its default entrypoint is `latch-policy`. Override it with
`--entrypoint latch-relay`, `latch-quic`, `latch-ice` or `latch-stun`
as needed. Mount a private writable data volume, use a read-only root
filesystem and drop capabilities. Publish only the required TCP or UDP
ports. Use the same protected volume for restarts of a given service.

## Shared authorization

`latch-policy` provides one authority for multiple Latch servers. Its
SQLite database atomically enforces per-issuer, per-subject token buckets
and durable invite-fingerprint revocations. Each decision is authenticated
over pinned Latch TLS. Only explicitly configured administrators can revoke.
The requesting peer must be the issuer in the decision. Application-specific
object authorization remains the responsibility of the application.

Create a private JSON file mapping each issuer peer ID to
`["policy.decide"]` and each administrator peer ID to
`["policy.revoke"]`. Start the authority with operator-controlled paths.

```sh
latch-policy --identity /data/policy-identity.json --clients /data/clients.json \
  --database /data/policy.db --invites-dir /data/invites \
  --admin ADMIN_PEER_ID --host 127.0.0.1 --advertise-host 127.0.0.1
```

Distribute the matching invite file privately to each issuer. Pin the
authority peer ID from `server.json` through a trusted channel. Configure
Python servers with `distributed_policy=PolicyClient(identity, invite_path,
authority_id)` from `latch.policy`. The identity must match the server's
identity. Node servers accept `distributedPolicy=createPolicyClient({
identity, inviteFile, expectedPeerId })` from `@latch/sdk`.
Unavailable authorities and timeouts deny the request. The server still
checks scopes and any local `authorize` callback.

An administrator sends `policy.revoke` with `issuer` and
`fingerprint` using its subject-bound invite and the authority peer ID.
The fingerprint is the SHA-256 hex digest of the exact invite token.
Revocation takes effect on subsequent requests, including open sessions.
Revoking one invite does not revoke other invites from the same issuer.
Invites are refreshed every 30 minutes and TLS certificates every seven
days. Distribute refreshed files before expiry or rotation.

The authority is a single deployment with a local SQLite database.
Multiple workers using the same local database serialize updates. Network
filesystems and multi-region replication are unsupported. Back up the
database and identity securely. An HA deployment requires a separately
designed, tested transactional store and failover strategy.

## Reverse relay

Create a private routes JSON object mapping each target peer ID to an array
of permitted client peer IDs. The relay never connects to caller-supplied
addresses.

```sh
latch-relay serve --identity /data/relay.json --routes /data/routes.json \
  --invites-dir /data/invites --host 0.0.0.0 --advertise-host RELAY_HOST
```

Give the target its `TARGET_ID.register.invite` and each client its
`CLIENT_ID.connect.invite` privately. Pin the relay ID from `relay.json`.
The target starts its normal Latch server on loopback, then registers an
outbound connection.

```sh
latch-relay agent --identity /data/target.json --invite /data/register.invite \
  --relay-peer-id RELAY_ID --target-port TARGET_TCP_PORT
```

Python clients pass `dialer=relay_dialer(identity, invite_path, relay_id)`
from `latch.relay` to `PeerClient`, and pin the target ID with
`expected_peer_id`. Use the target's ordinary subject-bound invite for
the request. Node clients can run the loopback adapter in the same network
namespace as the SDK.

```sh
latch-relay forward --identity /data/client.json --invite /data/connect.invite \
  --relay-peer-id RELAY_ID --target-peer-id TARGET_ID --port 18795
```

Pass a Node `dialer` that opens a TCP socket to `127.0.0.1:18795`.
Use `expectedPeerId` for the target. Protect the loopback listener from
other local users. The relay can observe connection metadata and traffic
volume. The inner TLS protects task contents from the relay.

## QUIC and ICE

Run a normal Latch server on loopback using the target identity, then run
the QUIC gateway with that same identity. The gateway forwards only to its
configured loopback TCP port.

```sh
latch-quic serve --identity /data/target.json --target-port TARGET_TCP_PORT \
  --host 0.0.0.0 --port 18794 --advertise-host TARGET_HOST \
  --descriptor-file /data/quic.descriptor
```

Distribute the refreshed descriptor over a trusted channel. Python uses
`quic_dialer(descriptor, target_id)` from `latch.quic` as the
`PeerClient` dialer. The descriptor expires and changes when the gateway
rotates its certificate. Node can use
`latch-quic forward --descriptor /data/quic.descriptor --expected-peer-id TARGET_ID --port 18795`
and a loopback TCP dialer.

For ICE, each endpoint creates a fresh signed offer with
`IceLink(identity, expected_peer_id, controlling=...)` from `latch.ice`.
Exchange offers privately because they contain short-lived ICE credentials.
One endpoint is controlling and the other controlled. Both call
`await link.connect(remote_offer)`. The target then calls
`await link.udp_bridge(target_port=QUIC_UDP_PORT)`. The client calls
`port = await link.udp_bridge()` and passes
`quic_dialer(descriptor, target_id, local_proxy_port=port)` to its
`PeerClient`. Run synchronous SDK calls using `asyncio.to_thread` while
the event loop is active. Close both links when finished.

The `latch-ice` command offers the same workflow using private offer files.
Start each endpoint with `--identity`, `--expected-peer-id`, `--role`,
`--offer-out` and `--offer-in`. Set `--target-port` on the gateway
side. Transfer each offer to the other side's input path through a trusted
private channel. The client prints its local UDP port on connection.
Remove stale input files before starting a new association.

For server-reflexive candidates, configure a trusted STUN server with
`--stun-host` and `--stun-port`. The optional `latch-stun` command
implements a bounded STUN Binding responder. Bind to an explicitly
controlled interface and restrict UDP ingress with a firewall. ICE rejects
private candidates by default. `--allow-private` is for controlled LAN
or container deployments. If ICE cannot establish connectivity, an
operator can explicitly configure the relay. There is no automatic fallback.

The Docker ICE test exercises signed offers, STUN discovery and QUIC over an
isolated bridge. It does not establish real-world NAT or CGNAT success rates.
Measure those on separate networks before deployment. UDP reachability,
firewall rules and trusted signaling remain deployment prerequisites.

## Key and certificate operations

TLS rotation replaces transport certificates while preserving identity keys
and existing sessions. New sessions require refreshed signed pins.
Identity keys require a separate operator-managed rollover and distribution
of new peer IDs. Store keys and invites with restricted permissions, use
encrypted volumes and protect backups. Monitor certificate expiration,
authority availability and invite refresh failures.
