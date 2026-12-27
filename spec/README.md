# Latch wire protocol v2

The v2 handshake is incompatible with the original v1 handshake. Both peers
must upgrade together. No downgrade is negotiated. TLS 1.3 with a pinned
certificate is the default. Cleartext is an explicit loopback-only lab mode.

## Framing

Each frame contains a four-byte unsigned big-endian length followed by a UTF-8
JSON object. The maximum body is 1 MiB, the hello maximum is 64 KiB, and the
challenge proof maximum is 4 KiB. Frames also have a maximum nesting depth of
32 and 10,000 JSON values. Invalid frames terminate the connection.

## Identity and invites

The peer ID is the lowercase SHA-256 hex digest of the raw 32-byte Ed25519
public key. An invite is unpadded canonical base64url payload bytes, a period,
and an unpadded base64url Ed25519 signature over those exact bytes. The JSON
payload contains `address`, `expires` in Unix seconds, `peer_id`,
`public_key` in standard base64, `scopes`, and normally `tls_cert` and
`subject_peer_id`. The TLS certificate is pinned by its DER bytes and its
common name must match the signed server peer ID. The subject identifies the
client allowed to use the invite. Transferable invites require an explicit
server opt-in.

The caller should obtain the expected server peer ID over a trusted channel
and configure it on the client. A self-signed invite alone does not establish
the real-world identity of its issuer.

## Handshake

1. The client establishes TLS and verifies the invite's certificate pin.
2. The client sends `hello` with `version: 2`, `peer_id`, `public_key`
   and `invite`.
3. The server verifies the invite, issuer, subject and revocation status, then
   sends `hello.challenge` with its `peer_id` and a fresh 32-byte random
   nonce encoded as lowercase hex.
4. The client signs the ASCII string formed by joining
   `latch-client-auth-v2`, the lowercase SHA-256 hex of the ASCII invite,
   nonce, client peer ID and server peer ID with newline characters.
   It sends `hello.proof` with the standard-base64 `signature`.
5. The server verifies the client key binding and signature, rechecks the
   invite, and sends `hello.ok`.

## Requests

Messages carry `type`, `from` and `to`. The server checks the identities
against the established session. A `task.request` carries a payload with
`task` and optional object `args`. The server checks expiry and revocation
on each request, requires a registered task and its scope, applies a
per-identity rate limit, validates the payload envelope and invokes the
optional authorization callback before dispatch. Unknown tasks are denied.
Applications must validate task-specific arguments, enforce resource ownership
and filter results. Handlers must implement idempotency for operations that
cannot safely be repeated.

Revocation is process-local unless a protected SQLite database is configured.
Processes sharing the same local database observe its revocations. Database
errors deny access. The database and identity keys must be protected by OS
permissions. Cross-host replication is outside this protocol.

## Conformance

Run the Docker verification suite described in `docs/testing.md`. It covers
both SDKs, negative security cases and TLS interoperability in both directions.
