# BlueDot Impact — Seed Grants (Latch AI-agent channel track)

- **URL:** https://bluedot.org/grants/seed  
- **Form:** https://web.miniextensions.com/1WXbILwEn01N1Rs190o4  
- **Deadline:** Rolling · decision ~9 days (tweet) / up to ~4 weeks (official)  
- **Amount:** $20k–$200k for 6–12 months (living, compute, tools, travel)  
- **Branch:** `grant/bluedot-seed`  
- **Seeking (form):** **Starting an organization** (project intended to grow beyond a one-off)

## Fit (honest)

BlueDot funds work that **reduces risks from advanced AI** (or biosecurity). Latch is not a biosecurity project.

The **allowed** Latch angle is **AI agent capability / tool-handoff security**:

Multi-agent systems increasingly move “work done” claims and tool rights through cloud accounts and vendor buses. Those paths are spoofable, centrally logged, and kill-switchable. Latch already implements **signed, scoped, expiring invites** + TLS peer identity for open peer channels. This Seed Grant funds turning that surface into a **first version of infrastructure useful to AI safety / agent-security practitioners** (threat model, agent-handoff profiles, honest measurement, docs), not inventing that Latch already stops catastrophic AI outcomes.

## Allowed claims today

- Working pre-1.0 Python + Node SDKs with Ed25519 identity and signed scoped expiring invites  
- TLS 1.3 with `peer_id` in certificate CN (lab / L1)  
- Cross-language invite vectors (`CROSS_LANG_OK`)  
- Dual MIT OR Apache-2.0 · public repo · no Layer-1 telemetry by default  
- Problem framing: capability handoffs between agents/tools need cryptographic scoping, not only SaaS ACLs  

## Forbidden claims

- Latch “prevents AGI catastrophe,” “solves alignment,” or “is biosecurity”  
- Field deployment inside frontier labs or with safety orgs (none claimed)  
- Guaranteed NAT hole-punch or production agent mesh  
- Fake co-founders, fake users, fake evals, or invented lab partnerships  
- That BlueDot funding is for general internet-freedom / journalism use cases (that is OTF’s angle — keep tracks separate)

## Human-ready pack

See **`docs/grants/bluedot/`** (`FACTS.md`, `APPLICATION_DRAFT.md`, `BUDGET.md`, `CHECKLIST.md`).

## Eligibility notes

- Mexico: OK (blocked: India, China, Russia, and listed sanction territories)  
- Solo founder: OK · BlueDot course: not required  
- Grants paid to individual founders by default  
- Expect monthly short updates + end report; return unspent funds if you stop  
