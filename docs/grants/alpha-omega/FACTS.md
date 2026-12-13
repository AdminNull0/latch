# Latch — security facts for Alpha-Omega (cut-off 2026-12-13)

## Identity

- **Project:** Latch — open agent-to-agent P2P SDK (Python + Node)  
- **Repo:** https://github.com/AdminNull0/latch  
- **Licenses:** dual MIT OR Apache-2.0 (OSI-approved)  
- **Maintainer:** Victor Alonso Altamirano Izquierdo · Mexico · AdminNull0  
- **Contact:** admin.null0@proton.me  
- **Branch:** `grant/alpha-omega-security`

## Why “critical” (honest, not inflated)

Latch is early (pre-1.0) but sits on a sensitive surface: **signed capability invites** + peer channels that research/agent tooling may adopt. Weak invite or identity binding becomes a trust bug that spreads to every consumer. AO funding is to harden that surface *before* wider adoption, not because we already have massive install base.

## Current security posture (true today)

| Area | State |
|---|---|
| `SECURITY.md` | Exists — report to admin.null0@proton.me; 7-day ack aim |
| Identity | Ed25519 keys; never commit `identity.json` / seeds |
| Invites | Signed, scoped, expiring capability tokens |
| Transport | TLS 1.3 with `peer_id` in cert CN (lab/L1 proven) |
| Conformance | Python ↔ Node invite vectors (`CROSS_LANG_OK`) |
| Telemetry | Layer 1 must not send project telemetry by default |
| Testing honesty | Docs distinguish L0 / L1 / L2 (no fake NAT claims) |
| CI | Python + Node + cross-lang on GitHub Actions |

## Known gaps (list freely — do not hide)

- No mutual TLS defaults / production cert pinning  
- Client `rejectUnauthorized` lab-mode paths still need production hardening  
- Identity↔certificate binding asserted more than cryptographically proven  
- No fuzz corpus for framing / handshake yet  
- No SBOM / SLSA provenance / signed release attestations as default release path  
- No completed third-party security audit  
- Invite replay / revocation semantics incomplete  
- No production users to claim; hardening is proactive  

## Other funding (disclose)

- Mozilla Fellowship LOI submitted Dec 2026 (no award yet)  
- Catalyst Exploratory submitted Dec 2026 (no award yet)  
- NLnet Restack submitted Dec 2026 (no award yet)  
- No Latch security funding received yet  
