# Alpha-Omega Q1 2027 — Phase 1 intake draft (English)

**Window:** 1–31 January 2027 (form opens Jan 1; **do not submit before**)  
**URL:** https://alpha-omega.dev/grants/how-to-apply/  
**Amount target (indicative for Feb SOW co-design):** $75,000 (9–12 months; scalable in co-design)  
**Applicant:** Victor Alonso Altamirano Izquierdo · admin.null0@proton.me  
**Project:** Latch · https://github.com/AdminNull0/latch · MIT OR Apache-2.0  

## Phase 1 — lightweight intake (copy into form)

### Project identity

Latch is open agent-to-agent P2P communication infrastructure: Ed25519 peer identity, signed scoped expiring invites, TLS 1.3 with `peer_id` in the certificate CN, dual Python (`latch-sdk`) and Node.js (`@latch/sdk`) SDKs (`0.2.0`), cross-language conformance checks, and a published living threat model (`docs/threat-model.md`). Layer-1 requires no central vendor account for the handoff.

### Why security funding matters now & ecosystem positioning

Agent toolchains increasingly delegate tool capabilities across independent machines. Weak peer binding, missing mutual authentication, replayable invites, and cross-language parser drift become systemic supply-chain and authorization risks as multi-runtime agents proliferate.

Existing standards solve adjacent layers but leave a specific unhardened gap for server-optional, cross-language P2P capability handoffs:

| Standard / System | Primary Assumption | Gap for Latch Layer-1 |
|---|---|---|
| **OAuth 2.1 / RAR** | Central authorization server & account lifecycle | Requires a mandatory IdP / central broker to mint and validate grants |
| **SPIFFE / SPIRE** | Organizational PKI & managed workload control plane | Heavy for independent peers across unrelated trust domains |
| **UCAN** | Capability delegation chain format (IPLD/DID ecosystem) | Different wire/identity model; Latch targets minimal Ed25519 + TLS 1.3 handoffs without a DID stack |
| **Macaroons** | Symmetric bearer caveats tied to a minting service | Not asymmetric peer-identity bound across mutually untrusted hosts |
| **MCP auth** | Client-to-server HTTP authorization model | Designed around hosted tool servers rather than direct peer-to-peer sessions |

Latch is early enough that focused security hardening sets safe-by-default cryptography, anti-replay rules, fuzzing, and release provenance **before** broader adoption locks in weak patterns.

### Current posture (honest, no unpatched vuln disclosure)

- **Implemented (`0.2.0`):** Ed25519 identities, signed scoped expiring invites, client + server scope enforcement, multi-task `PeerSession`, TLS 1.3 CN=`peer_id`, cross-language invite conformance (`scripts/cross_lang_invite.mjs`), CI + Docker L1 harness, `SECURITY.md`, living threat model v1 (`docs/threat-model.md`).
- **Known gaps (public docs):** no mutual TLS by default; lab demos allow disabling cert verification (`rejectUnauthorized=false`); no invite anti-replay (`jti`/nonce) or revocation/denylist; no continuous fuzz corpus yet; PyPI/npm packages, SBOMs, and signed release attestations not yet shipped; no third-party audit; internet NAT traversal (L2) not claimed.

### Desired outcomes if funded

1. **Mutual-TLS & pinning defaults:** Peer-identity pinning helpers and a fail-closed "TLS required" mode (eliminating lab `rejectUnauthorized=false` misuse).
2. **Invite anti-replay & revocation:** `jti`/nonce anti-replay and short-lived revocation/denylist semantics with expanded cross-language conformance vectors.
3. **Continuous fuzzing (OSS-Fuzz / ClusterFuzzLite):** Fuzz targets in CI for Python and Node invite verification and the 16 MiB framing parser.
4. **Supply-chain hardening:** SLSA provenance / Sigstore release signing, CycloneDX/SPDX SBOMs on PyPI (`latch-sdk`) and npm (`@latch/sdk`) releases, OpenSSF Best Practices Badge, and OpenSSF Scorecard target (`>= 8.0`).
5. **Independent third-party security audit:** Scoped cryptographic and protocol review of invite handling, framing, and TLS binding (co-scoped during February SOW design; deduplicated if OTF Security Lab covers audit).
6. **Vulnerability disclosure readiness & public reporting:** Recorded disclosure drill against `SECURITY.md` (GHSA/CVE workflow) and monthly public Alpha-Omega progress notes.

### Indicative budget breakdown ($75,000, 9–12 months — subject to Feb SOW co-design)

| Line item | Estimate | Notes |
|---|---|---|
| Core security engineering & protocol hardening | $36,000 | Maintainer execution across mTLS defaults, anti-replay/revocation, conformance vectors, fail-closed modes, and docs |
| Independent third-party cryptographic & protocol audit | $25,000 | External security firm review + remediation window (deduplicated/reallocated if OTF Security Lab `#24833` funds the audit) |
| Supply-chain & fuzzing pipeline | $8,000 | OSS-Fuzz / ClusterFuzzLite integration, SLSA/Sigstore release signing, SBOM automation, OpenSSF Scorecard & Best Practices Badge |
| Reproducible L2 security testbed & disclosure drill | $6,000 | Multi-network adversarial testing infrastructure, GHSA/CVE disclosure drill, and monthly public reporting |
| **Total (indicative)** | **$75,000** | Final scope, milestones, and payment schedule co-designed with Alpha-Omega in February |

**Parallel funding disclosure:** Latch has pending applications with other open-source/ecosystem funders (including **OTF Security Lab `#24833`** for an audit request). No overlapping deliverable will be double-funded; any award overlap will be explicitly deduplicated or reallocated during February SOW co-design.

### Execution readiness

Solo maintainer; core engineering can start immediately upon Month 3 disbursement. SOW is co-designed in February with Alpha-Omega security experts. No hiring is required for core milestones; the only external engagement is the independent third-party audit (selected with AO input or deduplicated against OTF Security Lab). `latch-sdk` (PyPI) and `@latch/sdk` (npm) publishing is queued ahead of/during Q1 so reviewers and downstream teams can install and verify releases directly.

### Criticality framing (careful)

Latch is **emerging** infrastructure for peer-to-peer capability handoffs, not yet critical path for millions of users. Impact thesis: fund hardening **before** dependency, so defaults, fuzzing, and release provenance are sound before research and production runtimes rely on it. This aligns with Alpha-Omega's mission to improve open-source security quality through direct maintainer engagement.

## Phase 2 prep (Feb co-design — outline only)

Proposal section checklist on `alpha-omega.dev`: Identity & Licensing · Current Posture · Desired Outcomes · Execution Strategy. Expand directly from `docs/threat-model.md`, this intake, and any external audit scoping feedback.
