# Research Software Catalyst — Exploratory Fund

- **URL:** https://researchsoftwarecatalyst.fund/apply/
- **Apply form:** https://web.miniextensions.com/RcEBnv1WK6uoKvruuid0
- **Deadline:** 2026-12-31
- **Award:** up to $50,000 · 3–6 months
- **Eligibility:** individuals / informal teams / non-profits worldwide — **not for-profit LLCs**
- **Branch / pack:** `docs/grants/catalyst/`  
- **Status:** **SENT 2026-12-18** (confirmation on miniExtensions form)

## Fit (honest)

Latch is open agent-to-agent P2P infrastructure. For Catalyst we emphasize the **verification / reproducibility** surface:

> Agentic verification tooling: signed invites + cross-language conformance so research teams can check that agent handoff claims travel over an authentic, scoped channel — not circular AI-to-AI assurance.

Maps to their example: *“Agentic verification tools that scaffold software testing and review”*.

## Allowed claims (today)

- Public dual-license SDK (Python + Node)
- Ed25519 identity, signed invites, framing, TCP + TLS 1.3 (`CN=peer_id`)
- Local + Docker L1 tests; `CROSS_LANG_OK`
- Docs: `docs/reproducibility.md`

## Forbidden claims

- NAT traversal measured / production users / PyPI-npm install base (unless true by submit time)
- “We make AI-generated research code correct” — we verify **channels and invites**, not model outputs
- For-profit applicant entity

## Proposed 3–6 month deliverables (draft)

1. Published conformance vector pack + CI badges on `main`
2. Repro guide + short video of cross-lang + TLS demos
3. Threat-note: invite misuse, cert pinning gaps, L0 vs L2 testing tiers
4. Workshop-ready curriculum page for research software maintainers adopting agent handoffs

## Budget sketch (illustrative, ≤$50k)

| Line | Amount |
|---|---|
| Protocol + conformance engineering | $28,000 |
| Docs / curriculum / video | $8,000 |
| Infra / CI | $4,000 |
| Overhead ≤10% | $4,500 |
| Contingency | $5,500 |

Adjust before Submit. Fiscal host: Hack Club Bank can pay individuals.
