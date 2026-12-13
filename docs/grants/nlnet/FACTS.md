# Latch — verified facts only (cite freely; do not invent beyond this)

Cut-off: **2026-12-12** unless you re-verify.

## Identity

- **Name:** Latch  
- **Repo:** https://github.com/AdminNull0/latch  
- **Licenses:** dual MIT OR Apache-2.0  
- **Applicant:** Victor Alonso Altamirano Izquierdo · Mexico · Individual  
- **Branch for this track:** `grant/nlnet-restack`

## What exists (runnable)

- Python package: Ed25519 identity, signed scoped expiring invites, length-prefixed JSON framing, TCP peers, TLS 1.3 with certificate `CN = peer_id`
- Node package (`@latch/sdk`): same protocol surface; local demos + tests
- Cross-language invite conformance: `node scripts/cross_lang_invite.mjs` → `CROSS_LANG_OK`
- Docker Compose L1: protocol across two containers on one host (`CONTAINER_E2E_OK`) — **not** two-network NAT proof
- Docs: `docs/testing.md` (L0/L1/L2 tiers), `docs/reproducibility.md`, `SECURITY.md`
- CI workflow: `.github/workflows/ci.yml` (Python + Node + cross-lang)

## What does **not** exist yet (do not claim)

- Measured STUN/hole-punch/DHT success rates on two real networks (L2)
- Noise XX / QUIC transport
- Store-and-forward mailbox
- Mutual TLS defaults / production cert pinning
- Published PyPI / npm packages with stranger install path
- External production users or pilots
- Completed security audit

## Suggested technical work for a Restack grant (future, if funded)

Pick a subset you can finish; NLnet likes concrete technical development:

1. Harden identity/invite path (anti-replay notes, scope enforcement, threat model v1)
2. Real two-host NAT measurements + relay fallback documentation
3. Optional Noise or QUIC path with Python↔Node conformance
4. Packaging (PyPI/npm) + five-minute install docs
5. Mailbox MVP with ≥1 backend

## Framing (theme words that fit Restack)

Use: open internet stack, P2P, local-first, peer identity, capability invites, encrypted transport, interoperable open standards, dual open licenses.  
Avoid as primary pitch: “AI product”, “agent platform SaaS”, “LLM app”.
