# Latch Conformance: open verification scaffolding for agent-to-agent research handoffs

**Applicant:** Victor Alonso Altamirano Izquierdo (individual, Mexico)  
**Email:** admin.null0@proton.me · **GitHub:** AdminNull0  
**Repository:** https://github.com/AdminNull0/latch  
**Duration:** 6 months (Apr–Sep 2027) · **Request:** USD 48,000  

---

## 1. What problem or opportunity are you trying to address?

AI-assisted research software increasingly uses agents that claim work is done (“tests passed”, “files edited”). When those claims move between tools and machines, trust often collapses to screenshots or copy-paste. If both the agent and its tests are AI-generated, validation can become circular.

**Problem:** research teams lack a small, open, checkable channel that answers: who is speaking, what capability they were granted, and whether two implementations agree on the bytes.

**What we will create:** Latch Conformance — a published vector pack, CI gate, verification CLI, maintainer threat note, and short curriculum/video so labs can verify agent handoff *channels* (invites, scopes, identity binding), not model scientific correctness.

**Who it helps:** research software engineers, lab PIs adopting agents, educators teaching trustworthy AI-assisted workflows.

**Contribution:** open infrastructure others can run without talking to us, under OSI dual MIT/Apache-2.0 and CC BY for docs.

## 2. How is the community addressing this today, and where are the gaps?

Today teams rely on informal screenshots, chat paste, proprietary SaaS agent accounts, or ad-hoc scripts with no shared conformance suite across languages. Gaps: (a) no portable signed capability invite with dual-SDK checks; (b) circular AI-to-AI assurance; (c) unclear L0/L1/L2 testing tiers for handoffs; (d) weak documentation of invite misuse and TLS identity risks for maintainers. Latch already ships a dual SDK and living threat model; the gap this grant closes is **research-ready conformance packaging, CLI, and curriculum**, not inventing P2P from scratch.

## 3. What is your proposed approach? Why expect it to succeed?

**Activities / outputs**

1. Conformance vector pack + CI on every commit  
2. Verification CLI (`latch verify-invite` / cross-lang)  
3. Threat note for research maintainers (invite misuse, pinning gaps, L0/L1/L2)  
4. Curriculum page + 3–5 min repro video  

**Distinctive insight:** verify the *channel and invite*, not the model. Complements existing testing tools rather than replacing them.

**Prior work (feasibility):** Latch `0.2.0` — Ed25519 invites, scopes client+server, PeerSession, TLS CN=`peer_id`, `CROSS_LANG_OK`, Docker L1 tests, `docs/threat-model.md`. Solo maintainer with a track record of shipping end-to-end open systems under AdminNull0.

**Users:** early adopters via public issues/PRs; curriculum drafted for RSE workshops. Design stays adaptable as agent stacks change because Layer-1 stays protocol-small.

Out of scope: production NAT/DHT, for-profit fleets, claiming AI outputs are scientifically correct.

## 4. Who will use or benefit, and what difference will it make?

Primary users: RSEs and labs that already run agents for software tasks and need reproducible handoff checks. Beneficiaries beyond the applicant: any lab that can clone the vector pack and run CI without contacting us. Demand signal: Edinburgh/Catalyst priority on agentic verification tooling; Latch demos and docs already exist for local handoffs. Difference: a reusable open method and artifacts instead of one-off lab scripts.

## 5. Risks, limitations, and unintended consequences

| Risk | Mitigation |
|---|---|
| Overclaiming “AI correctness” | Explicit scope: channel/invite verification only |
| Solo delivery risk | Six-month scope capped; unpaid reviewers welcome |
| NAT / internet success not proven | Honest L0/L1/L2 labels; NAT out of grant scope |
| Dual-SDK divergence | Vector pack + CI as first milestone |

Limitations we will **not** address: making generative models produce correct science; production censorship circumvention; commercial SLA hosting.

## 6. Major activities and timeline (6 months)

| Month | Activity | Deliverable |
|---|---|---|
| 1 | Vector pack + CI badges | Fixtures on `main`, green CI |
| 2–3 | Verification CLI + cross-lang expansion | Installable CLI path (documented; no host-pip mandate) |
| 4 | Threat note + curriculum draft | Public docs under CC BY |
| 5–6 | Video, polish, research tag | 3–5 min video + tagged release |

## 7. How will you know the project succeeded?

- Vector pack runs in CI on every commit (pass/fail public)  
- CLI verifies a sample invite in ≤ one command from docs  
- Threat note + curriculum published; video linked from README  
- At least one external RSE / lab reproduces the cross-lang check (issue or short note)  
- All software OSI-licensed; docs CC BY  

---

*End of narrative (≤5 pages). Budget uploaded separately.*
