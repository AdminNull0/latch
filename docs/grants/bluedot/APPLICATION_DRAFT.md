# BlueDot Seed Grant — application draft (Victor voice-check before Submit)

**Form:** https://web.miniextensions.com/1WXbILwEn01N1Rs190o4  
**Info:** https://bluedot.org/grants/seed  

---

## Email *

`admin.null0@proton.me`

## Where are you based? *

Mexico

## Where can we learn more about you? *

- https://github.com/AdminNull0  
- https://github.com/AdminNull0/latch  
- (add LinkedIn / personal site if Victor wants)

## What are you seeking funding for? *

**Starting an organization**

(Latch already exists as open-source code; the Seed Grant is to grow it into a sustained project/org focused on secure agent capability handoffs — not a one-week discrete task.)

## Complete this sentence: I will spend [duration] doing X, so that Y. *

I will spend **12 months** hardening and productizing Latch as open, dual-licensed infrastructure for **cryptographically scoped agent-to-agent tool and capability handoffs**, so that multi-agent systems can exchange short-lived rights over a peer channel instead of only through spoofable, kill-switchable central buses — with honest threat documentation for AI safety and agent-security practitioners.

---

## Your project proposal *

**What for.** Seed funding to start Latch as a focused organization/project: open Layer-1 channels where peers prove identity and grant **signed, scoped, expiring** capabilities for agent/tool handoffs.

**Problem.** As agent systems proliferate, “who may call this tool / for how long / on whose behalf” increasingly travels through cloud accounts, vendor agent buses, and opaque pastes. Those paths concentrate metadata, enable account-level kill switches, and make forged or over-broad handoffs an authorization failure mode that scales with adoption. AI safety and agent-security work needs primitives that treat capability transfer as a first-class, inspectable protocol concern — not only as a SaaS ACL.

**Hypothesis.** A small, open, server-optional peer channel with cryptographic invites can become useful infrastructure for private, scoped handoffs between agent runtimes and human operators — complementary to alignment research, evals, and oversight, not a substitute for them.

**Evidence I can execute.** Latch already has working Python and Node SDKs (Ed25519 identity, signed scoped expiring invites, TLS 1.3 with peer_id in the certificate CN, cross-language invite vectors `CROSS_LANG_OK`, CI, `SECURITY.md`, honest L0/L1/L2 testing docs). Repo: https://github.com/AdminNull0/latch · dual MIT OR Apache-2.0. I do **not** claim lab partnerships, production agent meshes, measured NAT success, or that Latch reduces catastrophic AI risk today.

**Plan (first months).**

1. **Months 1–3 — Agent-handoff threat model + invite hardening.** Publish threat model v1 aimed at capability spoofing, replay, over-broad scope, and central-bus dependency. Harden invite lifecycle (anti-replay, scope/expiry enforcement) with tests.  
2. **Months 3–8 — Profiles + measurement.** Define an “agent tool-handoff” profile (invite scopes, failure modes, operator docs). Run two-network NAT measurement honestly; optional relay that cannot read plaintext and is never a required hub.  
3. **Months 6–10 — Packaging for practitioners.** PyPI/npm install path, conformance badges, reference demos for two peers exchanging a scoped tool right.  
4. **Months 9–12 — Feedback + follow-on.** Seek early feedback from agent-security / safety-engineering practitioners (no fake logos). Write a short end report and a proposal packet suitable for larger funders BlueDot can introduce.

**Success signals (how I’ll know it’s working).** Public threat model; CI-gated invite/security tests; installable packages; written L2 measurement (including failures); at least a small number of informed external reviews of the handoff profile — not vanity download charts.

**Honesty boundary.** This is **AI agent channel / capability-handoff security**, not biosecurity, not “we solve alignment,” and not a copy of Latch’s internet-freedom framing used for other funders.

**Other applications (disclose).** Mozilla Fellowship LOI, Catalyst Exploratory, NLnet Restack, and OTF IFF Concept Note submitted Dec 2026; no Latch awards yet.

---

## Share the best existing work sample (up to 3 links) *

1. https://github.com/AdminNull0/latch — dual-language SDK + docs  
2. https://github.com/AdminNull0/latch (SECURITY.md + testing honesty / L0–L2 docs in-repo)  
3. Cross-language invite conformance evidenced in repo CI / `CROSS_LANG_OK` vectors  

(Prefer linking specific paths/commits at submit time if Victor pins them.)

## What was your contribution, and strongest evidence it was useful? *

I am the sole designer/implementer of Latch to date: Python SDK/CLI, Node SDK (`@latch/sdk`), Ed25519 identity, invite format, TLS CN=peer_id binding, Docker L1 harness, cross-lang vectors, CI, and security/testing docs. Strongest evidence is the **public, runnable artifact** itself — others can clone, run tests, and inspect invite/TLS behavior without trusting marketing. It is early (pre-1.0); usefulness today is as a concrete primitive and honest lab/L1 baseline, not as proven production safety infrastructure.

---

## If the grant was not a good use of time/funding in retrospect — what happened? (~150 words) *

Early signs: no credible agent-security or safety-engineering practitioner engages with the handoff profile after months 3–4; the threat model stays generic internet-security language with no agent-specific failure modes; packaging ships but nobody tries the scoped-invite demos; or I drift into building a hosted SaaS mesh that reintroduces the central bus we claimed to avoid. Another failure: over-claiming risk reduction for catastrophic AI outcomes to chase funding, then being unable to defend it on a diligence call. If I noticed those signs I would narrow to one sharp profile (e.g. human-approved tool-right handoff between two runtimes), publish negative results on NAT/relay, and stop or return unspent funds rather than inflate impact. BlueDot’s monthly update cadence is the checkpoint to catch this early.

---

## Grant amount ($) *

`95000`

## Start date *

Prefer **2027-02-01** (or first Monday after award). Flexible ±4 weeks.

## Requested duration in months *

`12`

## Standardized budget *

See `BUDGET.md` (paste summary below):

- Living costs (Mexico, full-time maintainer): ~$60,000  
- Compute / devices / staging networks for L2 measurement: ~$8,000  
- Tools (CI minutes, domains, signing, cloud scraps): ~$4,000  
- Travel (1–2 collaborator/funder trips): ~$10,000  
- Contingency / legal/tax advisory for grant income: ~$5,000  
- **Total:** ~$87,000–$95,000 (request **$95,000**)

Optional: link a Google Sheet at submit if Victor creates one.

## If we don't fund your full request, smallest useful grant? *

**~$45,000 / 6 months** — enough for full-time living + minimal compute to finish threat model v1, invite hardening, one agent-handoff profile + docs, and a public progress report. Would defer two-network NAT campaign and most travel.

## Constraints affecting start date or duration *

Individual applicant in Mexico; grant paid to founder (not a company yet). Parallel Latch applications to other funders are disclosed — if another award lands for overlapping work, I will tell BlueDot immediately and adjust scope to avoid double-paying the same deliverables. No visa/relocation required for the default plan.

## Where did you hear about this opportunity? *

https://x.com/benmathew/status/2132250186466410910 (BlueDot Seed Grants amplified by @benmathew) · https://bluedot.org/grants/seed

## Data sharing *

Victor chooses at submit (opt-in does not affect decision per BlueDot).

## If funded, share name/grant on website? *

**Yes** (default recommendation — public OSS track record helps).
