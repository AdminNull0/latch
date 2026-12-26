# Latch threat model v1 (pre-1.0)

**Status:** living document for builders and grant reviewers. **Not** a third-party audit.  
**Scope:** Latch Layer-1 protocol as implemented in this repository (Python + Node SDKs).  
**Date:** 2026-12-18 · **Version:** aligns with SDK `0.2.0`

## 1. System overview

Latch lets two peers:

1. Authenticate an **invite** (Ed25519-signed JSON: address, scopes, expiry, `peer_id`, public key).  
2. Open a TCP session (optionally **TLS 1.3** with `peer_id` in the certificate CN).  
3. Exchange framed JSON messages (`hello`, `task.request`, `task.result`, `ping`/`pong`, `close`).  
4. Enforce **scopes** on both client and server for each task.

Layer-1 does **not** include NAT traversal, relays, payment rails, Goose/OAP integration, or a hosted control plane.

## 2. Assets

| Asset | Sensitivity |
|---|---|
| Ed25519 seed / `identity.json` | Critical — peer impersonation |
| Invite token | High — capability to connect and run scoped tasks until expiry |
| On-wire task payloads | Context-dependent (may include tool args) |
| `peer_id` binding | Integrity of “who I think I’m talking to” |

## 3. Trust boundaries

| Boundary | Control today | Residual risk |
|---|---|---|
| Invite signature | Canonical JSON bytes signed; verify before connect | No revocation / denylist |
| Invite expiry | Checked at verify time | Clock skew; no not-before |
| Scopes | Client pre-check + server `scope_denied` | App must map tasks → scopes correctly |
| TLS server identity | Invite pins server cert; client `CERT_REQUIRED` / `rejectUnauthorized: true`; CN = `peer_id` | Explicit lab hatch `LATCH_TLS_INSECURE_LAB=1` (off by default) |
| Mutual TLS | Not required | Client not cryptographically bound by default |
| Transport cleartext | Allowed for local demos | Misuse as “production” |
| Cross-language parsers | Conformance script | Divergence remains a funded hardening target |

## 4. Attacker goals & mitigations

| # | Goal | Mitigation present | Gap / funding target |
|---|---|---|---|
| 1 | Forge invite | Signature + peer_id/key binding | Quantum-era / key theft still fatal |
| 2 | Replay expired invite | `expires` check | Need anti-replay nonce / one-time use |
| 3 | Use invite beyond scopes | Client + server scope checks (0.2.0) | Richer PDP / policy language |
| 4 | Impersonate server over TLS | CN=`peer_id` match | Mutual auth defaults; pinning helpers |
| 5 | Downgrade to cleartext | Docs + honesty labels L0/L1/L2 | Fail-closed “TLS required” mode |
| 6 | Parser / framing bugs | 16 MiB frame cap; tests | Fuzzing invite + framing |
| 7 | Cross-lang divergence | `scripts/cross_lang_invite.mjs` | Broader vector corpus + CI gates |

## 5. Assumptions

- Operators protect `identity.json` (mode `0600` best-effort).  
- Demo handlers (`tool.echo`, session summary) are **not** production business logic.  
- Internet NAT success is **not** claimed until L2 measurements exist.  
- External policy engines (e.g. Open Agent Passport) sit **beside** Latch, not inside it yet.

## 6. Out of scope (this document)

Bitcoin/Lightning, alignment/AI-safety claims, hosted multi-tenant fleets, legal compliance programs.

## 7. Next hardening milestones

1. Mutual-auth / pin helpers with secure defaults  
2. Invite anti-replay (nonce / jti) without breaking honest migration  
3. Fuzz framing + invite verify  
4. SBOM + signed release attestations  
5. Disclosure drill recorded against `SECURITY.md`
