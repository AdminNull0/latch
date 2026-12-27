# S-01 — Transport encryption choice (interim)

**Date:** 2026-12-12  
**Status:** Accepted for v0.2 lab path  

The v2 wire protocol supersedes the lab verification bypass. TLS pinning is
enabled by default, and verification bypasses are rejected. See
[`spec/README.md`](../README.md).
**Decision:** TLS 1.3 with self-signed ECDSA cert; CN = Ed25519 `peer_id`.

## Why

- Spec allows Noise XX **or** TLS 1.3 with channel binding to peer identity.
- `cryptography` + stdlib `ssl` are already dependencies / available; no new native stack.
- Encrypted invites carry the server certificate PEM. The client pins that cert (`CERT_REQUIRED` / `rejectUnauthorized: true`) and rejects the TLS peer if cert CN ≠ invite `peer_id` (`peer_mismatch`).
- Lab escape hatch `tls_insecure_lab` / `LATCH_TLS_INSECURE_LAB=1` is explicit and off by default.

## What this is / is not

- **Is:** real TLS 1.3 on the wire for `PeerServer(encrypted=True)` / `PeerClient(encrypted=True)`.
- **Is not yet:** Noise XX, QUIC/iroh, mutual TLS with Ed25519 certs, or internet NAT proof.

## Follow-ups

- Spike Noise XX when Node mirror exists (cross-language vectors).
- Prefer QUIC after UDP-capable L2 environment is available.
