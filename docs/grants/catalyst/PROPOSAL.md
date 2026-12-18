# Latch Conformance: verification scaffolding for trustworthy agent-to-agent research handoffs

**Applicant:** Victor Alonso Altamirano Izquierdo (individual, Mexico)  
**Email:** admin.null0@proton.me · **GitHub:** AdminNull0  
**Repo:** https://github.com/AdminNull0/latch  
**Duration:** 6 months (anticipated Apr–Sep 2027) · **Request:** $48,000  

---

## 1. Problem

AI-assisted research software increasingly uses agents that claim work is done (“tests passed”, “files edited”). When those claims move between tools and machines, trust often collapses to screenshots or copy-paste. If both the agent and its tests are AI-generated, validation can become circular. Research teams need a **small, open, checkable channel**: who is speaking, what capability they were granted, and whether two implementations agree on the bytes.

## 2. What exists today (honest)

Latch is a dual-licensed (MIT OR Apache-2.0) P2P SDK for agent-to-agent handoffs. As of **2026-12-18** (SDK `0.2.0`):

- Python and Node packages with Ed25519 identity and signed, scoped, expiring invites  
- Scopes enforced on **both** client and server; multi-task `PeerSession`  
- Length-prefixed framing; local TCP peers; TLS 1.3 with `peer_id` in certificate CN  
- Automated tests; demos exit 0; Python↔Node invite conformance (`CROSS_LANG_OK`)  
- Docker L1 protocol tests on one host — **not** internet NAT proof  
- Living threat model v1 published (`docs/threat-model.md`) — **not** a third-party audit  

Docs: `docs/reproducibility.md`, `docs/testing.md`, `docs/getting-started.md`.

We verify **channels and invites**, not that model outputs are scientifically correct.

## 3. What we will do (6 months)

1. **Conformance vector pack** — frozen invite/handshake fixtures in-repo with CI on every commit  
2. **Verification CLI** — `latch verify-invite` / cross-lang check as a one-command research tool  
3. **Threat note for research maintainers** — invite misuse, identity binding gaps, L0/L1/L2 testing tiers (expand the living threat model into a curriculum-ready note)  
4. **Curriculum page + 3–5 min repro video** — so other labs can reuse the method under OSI licenses  

Out of scope for this award: production NAT/DHT, premium hosting, for-profit fleet products.

## 4. Why Catalyst / who benefits

Matches “agentic verification tools that scaffold software testing and review.” Beneficiaries: research software engineers, lab PIs adopting agents, and educators teaching trustworthy AI-assisted workflows. Output is public infrastructure others can run without talking to us.

## 5. Team

Victor Altamirano — independent engineer (Mexico). Ships end-to-end open systems under AdminNull0; no-mocks discipline. Solo exploratory grant; collaborators welcome as unpaid reviewers.

## 6. Schedule

| Month | Milestone |
|---|---|
| 1 | Vector pack + CI badges |
| 2–3 | Verification CLI + cross-lang expansion |
| 4 | Threat note + curriculum draft |
| 5–6 | Video, polish, public research tag |

## 7. Budget

| Line | Amount |
|---|---|
| Protocol + conformance engineering | $28,000 |
| Docs / curriculum / video | $8,000 |
| Infra / CI | $4,000 |
| Overhead (10%) | $4,500 |
| Contingency | $3,500 |
| **Total** | **$48,000** |

Payable to individual via Hack Club Bank (Catalyst fiscal path). Indirect ≤10% included above.

## 8. Open licensing

Software: OSI dual MIT OR Apache-2.0. Documents: CC BY 4.0. No proprietary lock on funded outputs.
