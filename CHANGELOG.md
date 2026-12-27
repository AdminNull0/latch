# Changelog

## Unreleased

## 0.5.0

- Add a persistent Node channel runtime and CLI compatible with Python state.
- Send structured messages by default and negotiate individual schema digests.
- Require explicit bilateral opt-in for raw text and local grants for tasks.
- Add Docker tests for Python–Node delivery, tasks and schema changes.
- Break compatibility with the v1 command handshake. Upgrade both peers together.

## 0.4.0

- Add interoperable encrypted A2A tasks, Node and Python CLIs and durable runtimes.
- Add persistent peer approval, encryption-key rotation and revocation.
- Add Docker-only multi-agent outage and soak tests.

### 0.3.0

- Add an optional self-hosted SQLite agent mailbox with recipient access
  controls, idempotent sending, pagination and a hardened Docker image.
- Add local invite revocation and private invite-file output to the CLI.

- Breaking wire change to the v2 authenticated client handshake.
- Require subject-bound invites by default and deny unregistered tasks.
- Enable pinned TLS by default and disable certificate verification bypasses.
- Enforce expiry and revocation on every request, with optional SQLite persistence.
- Add connection limits, frame deadlines, identity rate limits, policy hooks and security events.
- Add Docker-only verification and cross-language TLS regression tests.

### Changed
- TLS clients pin the invite certificate and verify CN against invite `peer_id`. `CERT_NONE` / `rejectUnauthorized: false` are no longer the normal path.
- The previous lab hatch `LATCH_TLS_INSECURE_LAB=1` is rejected.
- Encrypted invites include the server `tls_cert` PEM so Python and Node clients can fail closed on a mismatched identity.

## 0.2.0 — 2026-12-18

### Added
- Scoped task rights enforced on **client and server** (`tool.*`, `session.read`)
- `PeerSession` multi-task API (one hello, many asks) — Python + Node
- `examples/scoped-handoff` demo (`SCOPED_HANDOFF_OK`)
- Stable English error codes (`malformed_token`, `token_expired`, `scope_not_granted:…`)
- Threat model v1 (`docs/threat-model.md`), scopes guide (`docs/scopes.md`)
- Quickstart scripts using `PYTHONPATH` (no host pip)

### Changed
- SDK version bump to `0.2.0`
- README / getting-started reflect product-quality handoff story

## 0.1.x

Initial dual SDK (Python + Node), TLS CN=`peer_id`, cross-lang invites, Docker L1.
