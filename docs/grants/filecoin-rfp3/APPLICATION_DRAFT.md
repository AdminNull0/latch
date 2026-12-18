# Filecoin ProPGF R&D — RFP 3 application draft (English)

**RFP:** 3 — Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents  
**Apply:** https://app.filpgf.io/programs/1505/apply (sign in first)  
**Review note:** submissions after 15 Dec 2026 enter review from **7 Jan 2027**  
**Cap:** ≤100k USDC · this proposal requests **48,000 USDC** · 4 months  

## Honesty gate

Latch today is **not** a UCAN implementation. It is a dual-SDK P2P handoff with Ed25519 scoped invites, TLS `peer_id` binding, and multi-task sessions (`0.2.0`). This proposal answers RFP 3 by delivering the **AI-agent reference flow** and **JS-side EIP-712 / receipt path** that RFP 3 lists as in-scope, while integrating existing UCAN libraries rather than claiming we already own the Rust/Go cores.

## 1. Project links and contacts

| Field | Value |
|---|---|
| Project name | Latch + UCAN agent reference flow (Filecoin Pay) |
| GitHub | https://github.com/AdminNull0/latch |
| Website | https://github.com/AdminNull0/latch |
| Team lead | Victor Alonso Altamirano Izquierdo — maintainer |
| Email | admin.null0@proton.me |
| Handles | AdminNull0 (GitHub); prefer email / Filecoin Slack when available |
| Category | RFP 3 |
| Open source | MIT OR Apache-2.0 |

## 2. Scope (mapped to RFP 3)

**In this grant we will ship:**

1. **EIP-712 typed-data schemas** for capability delegation and invocation envelopes usable with EVM wallets (MetaMask-readable), aligned with UCAN delegation/invocation fields and Latch scope attenuation.  
2. **JS varsig / EIP-712 codec path** (TypeScript in Latch Node package or sibling module) that signs and verifies those envelopes; document interop expectations vs upstream UCAN JS.  
3. **Receipt recording** for agent invocations: structured receipt of what the agent did (task id, scopes used, result hash, timestamp), following UCAN Receipt direction; publish schema + example vectors.  
4. **AI-agent reference flow demo:** wallet owner delegates a narrow capability (e.g. spend up to X USDFC on Filecoin Pay for 7 days) → agent holds attenuated capability → receiving service validates chain off-chain → Latch session carries scoped task traffic → Receipt records the invocation.  
5. **Interop test vectors** (valid chains, expiry, invalid signatures, EIP-712 edge cases) in-repo with CI; contribute PRs upstream where vectors belong in shared UCAN suites.  
6. **Public write-up** of ambiguities hit in core UCAN / Receipt drafts (editorial notes, not a unilateral “finalised spec” claim unless co-authored with maintainers).

**Out of scope (per RFP + honesty):** production agent framework; new signature schemes beyond EIP-712/WebAuthn; on-chain UCAN Solidity verifier; claiming sole ownership of final UCAN Receipt RFC without maintainer co-sign.

**WebAuthn:** stretch milestone — prototype WebAuthn in varsig if schedule allows; otherwise document gap and handoff notes.

## 3. Funding & milestones

**Total: 48,000 USDC**

| Milestone | Deliverable | USDC | Month |
|---|---|---|---|
| M1 | EIP-712 schemas + JS sign/verify for delegation/invocation; vector pack v0 | 14,000 | 1–1.5 |
| M2 | Receipt schema + Latch session integration; CI vectors | 16,000 | 2–3 |
| M3 | End-to-end agent demo (Filecoin Pay capability path) + public report + upstream PRs | 18,000 | 3–4 |

## 4. Team

Solo maintainer (Mexico). Prior Filecoin/Protocol Labs funding: **none**. Latch 0.2.0 already ships scoped invites + PeerSession — the missing piece for RFP 3 is wallet-readable UCAN/EIP-712 + Receipt + Filecoin Pay demo, not inventing P2P from scratch.

## 5. Impact / Network 2026 objectives

- Network security and resilience (capability attenuation vs raw key handoff to agents)  
- Flagship client adoption (usable agent payment/storage delegation path)

## 6. Forbidden claims

- Do not say Latch “is UCAN” today  
- Do not promise production wallet product or on-chain verifier  
- Do not invent Rust/Go library ownership we do not have  
