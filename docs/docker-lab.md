# Docker Desktop integration laboratory

The lab runs on one Docker host. It creates a unique Compose project with
isolated internal networks and disposable volumes. No host ports are published.
The first build downloads the image and package dependencies.

## Run on Windows

From the repository root, with Docker Desktop running in Linux container mode:

```powershell
.\docker\run-lab.ps1
.\docker\run-lab.ps1 -LoadCount 100 -TimeLimitMinutes 20
```

The script saves a sanitized report and periodic Docker CPU, memory and
network statistics under `docker/lab-results/<run>/`. It removes the
containers, networks and volumes belonging to its uniquely named project
when finished. A nonzero exit code means the lab failed or timed out.
The default load is 25 requests per agent, with up to four requests in
flight per agent during the load phase. The maximum configurable count is
1,000 per agent. Increase it gradually according to available RAM and CPU.

## Topology

Four agents run in separate containers with separate identity volumes. The
target, policy authority, relay, STUN responder, network intermediary and
controller also run in separate containers. QUIC runs alongside the target.
The initialization container creates the temporary identities and exits.
The target and agents communicate across separate internal networks through
the intermediary or relay. The ICE test uses a separate internal network.

The intermediary is the only container granted `NET_ADMIN`, scoped to
its own network namespace. It tries Linux `tc netem`. Some Docker Desktop
kernels lack the netem scheduler. In that case the report identifies
`application` mode, which delays TCP chunks and delays or drops UDP
datagrams. Application mode cannot reproduce TCP packet retransmission,
congestion control or kernel-level packet loss. A direct connection cut
also closes active proxied TCP streams and rejects new ones.

## Scenarios

The controller checks direct TLS, reverse relay, QUIC, signed ICE/STUN
connectivity, wrong-subject rejection, delay and loss, a direct connection
cut with relay access, certificate rotation, concurrent load, authority
outage and recovery, and invite revocation. Results include per-agent
request counts and latency percentiles. Node uses the local forwarder for
relay and QUIC. The ICE scenario uses Python.

The lab uses a shared writable coordination volume for commands, signed
invites and results. This is a test harness and is unsuitable as a production
trust boundary. Private identity keys remain in separate volumes except
for the one-time initialization container. The reports omit invite tokens
and private keys.

This lab cannot establish real-world NAT or CGNAT traversal rates, independent
host failure behavior, production capacity or an independent security audit.
Use separate networks and hosts for those measurements.
