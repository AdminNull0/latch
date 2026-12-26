# Changelog

## Unreleased

### Changed
- TLS clients pin the invite certificate and verify CN against invite `peer_id`. `CERT_NONE` / `rejectUnauthorized: false` are no longer the normal path.
- Lab hatch `LATCH_TLS_INSECURE_LAB=1` remains available and is off by default.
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
