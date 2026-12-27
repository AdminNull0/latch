# Latch threat model

## Scope

This model covers the v2 wire protocol and Python and Node SDKs. It is a
maintained engineering document. Independent security review remains pending.

## Assets and trust boundaries

- Ed25519 identity seeds and TLS private keys must remain private.
- Signed invites contain permissions, addresses and certificate pins. Treat
  them as sensitive even when bound to a client.
- Task arguments and results may contain application secrets.
- The server trusts its configured task registry, policy callbacks, handlers,
  OS, clock and protected local revocation database.
- The client must obtain the intended server identity through a trusted
  channel. An invite signed by an unknown key establishes only key possession.

## Controls

| Threat | Control | Residual risk |
|---|---|---|
| Server impersonation | Signed invite, TLS 1.3 and exact certificate pin | Compromised identity or untrusted initial invite |
| Client impersonation | Fresh Ed25519 challenge, subject-bound invite | Stolen client key |
| Challenge replay | Random nonce bound to invite and both peer IDs | Compromised endpoints |
| Privilege escalation | Registered tasks, scope checks and optional authorization callback | Application must enforce object ownership and validate arguments |
| Expired or revoked invite | Check before each request; optional SQLite revocations | Revocation does not undo work already running |
| Resource exhaustion | Connection, frame, deadline and per-identity rate limits | Distributed abuse and handshake floods require deployment controls |
| Secret leakage | Private identity file creation and no token fields in security events | Operators must protect files, memory and application logs |

## Operational requirements

Use subject-bound invites and a protected local revocation database for
persistent revocation. Transferable invites are an explicit opt-in. Keep
system clocks synchronized. Protect database files and their parent directory
with OS permissions. Rotate identities and distribute replacement pins through
a trusted channel. TLS certificates are generated when the server starts and
expire after 30 days. The service CLIs rotate them every seven days by default
and refresh invites. Distribute fresh pins after rotation or restart.

Register each application task explicitly. Validate task-specific arguments,
authorize access to each resource and filter response fields. Use idempotency
keys or transactional controls for operations with side effects. Configure
security event collection and alerting for the deployment. Policy and task
callbacks must enforce their own upstream deadlines and cancellation.

## Remaining boundaries

Default rate limits and revocation databases are local. The optional
[policy authority and transports](transports-and-policy.md) provide shared
quotas, revocation, a reverse relay, QUIC and ICE. The authority uses one
local SQLite database and has no automatic high-availability failover.
Hardware key storage and independent review remain deployment work.
Cleartext is available only by explicit loopback lab configuration.
Certificate verification bypasses are rejected.

Docker tests establish local protocol behavior and container connectivity.
They do not establish internet reachability, availability under attack or
independent audit assurance.
