# Alpha-Omega Q1 2027 — Phase 1 intake draft (English)

**Window:** 1–31 January 2027 (form opens Jan 1; **do not submit before**)  
**URL:** https://alpha-omega.dev/grants/how-to-apply/  
**Amount target (SOW later):** $50k–$75k  
**Applicant:** Victor Alonso Altamirano Izquierdo · admin.null0@proton.me  
**Project:** Latch · https://github.com/AdminNull0/latch · MIT OR Apache-2.0  

## Phase 1 — lightweight intake (copy into form)

### Project identity

Latch is open agent-to-agent P2P communication infrastructure: Ed25519 identity, signed scoped expiring invites, TLS 1.3 with peer identity in the certificate CN, dual Python and Node SDKs (v0.2.0), and a published living threat model. Layer-1 needs no central vendor account for the handoff.

### Why security funding matters now

Agent toolchains increasingly pass capabilities between machines. Weak invite binding, missing mutual auth, replayable tokens, and cross-language parser drift become systemic risk as agents proliferate. Latch is early enough that a focused hardening grant changes defaults before wide adoption locks in bad patterns.

### Current posture (honest, no unpatched vuln disclosure)

- Implemented: invite signatures, scopes enforced client+server, PeerSession, TLS CN=`peer_id`, cross-lang invite checks, CI/Docker L1 tests, `SECURITY.md`, threat model v1  
- Known gaps (public docs): no mutual auth by default; lab clients may disable cert verification; no invite anti-replay nonce; no fuzz corpus; SBOM/signed releases not yet shipped; NAT not claimed  

### Desired outcomes if funded

1. Mutual-auth / pinning helpers with secure defaults  
2. Invite anti-replay (jti/nonce) without breaking honest migration  
3. Fuzz targets for framing + invite verify in CI  
4. SBOM + signed release attestations  
5. Disclosure drill recorded against SECURITY.md  
6. Public monthly progress notes (AO requirement)

### Execution readiness

Solo maintainer; work can start in Month 3 disbursement window immediately. SOW co-designed in February with Alpha-Omega. No hiring required for core milestones; optional auditor subcontract only if AO co-design recommends it.

### Criticality framing (careful)

Latch is **emerging** infrastructure for agent channels, not yet critical path for millions of users. Impact thesis: fund hardening **before** dependency, so defaults are safe when research and production agents adopt P2P handoff. Aligns with AO mission to improve OSS security quality through maintainer engagement.

## Phase 2 prep (Feb co-design — outline only)

See proposal section checklist on alpha-omega.dev: Identity & Licensing · Current Posture · Desired Outcomes · Execution Strategy. Expand from `docs/threat-model.md` and this intake.
