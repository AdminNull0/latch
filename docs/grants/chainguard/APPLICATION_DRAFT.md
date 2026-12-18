# Chainguard Maintainers — form answers (English)

**Project name:** Latch  
**Repository:** https://github.com/AdminNull0/latch  
**License:** MIT OR Apache-2.0 (OSI dual)  
**Website / docs:** https://github.com/AdminNull0/latch (README + docs/)  
**Maintainer name:** Victor Alonso Altamirano Izquierdo  
**Maintainer email:** admin.null0@proton.me  
**GitHub handle:** AdminNull0  
**Role:** Sole maintainer / core committer  

## Short project description (≈2–4 sentences)

Latch is open agent-to-agent P2P infrastructure: Ed25519 identity, signed scoped expiring invites, TLS 1.3 with `peer_id` in the certificate CN, and dual Python/Node SDKs (v0.2.0). Layer-1 handoff needs no central vendor account. We publish a living threat model and CI/Docker protocol tests; NAT/DHT and hosted control planes are explicitly out of Layer-1 scope today.

## Why Chainguard / intended use

We will use hardened Chainguard Containers and Libraries for Python/Node CI images, Chainguard Checks / Actions for PR-identical validation, and Workspaces as isolated sandboxes for agent-driven PRs—so supply-chain and CI trust stay high while we harden invite anti-replay, mutual TLS defaults, fuzzing, and signed releases toward 1.0.

## Non-commercial confirmation

Latch does not sell paid tiers or commercial services. The project is grant- and donation-funded open source under AdminNull0.

## Status note (honesty)

Pre-1.0. Useful today for local/L1 demos and dual-SDK conformance; not claiming production NAT or large user adoption.
