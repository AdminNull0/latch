# Latch — Spiral grant proposal

**Applicant:** Victor Alonso Altamirano Izquierdo (AdminNull0) · Mexico  
**Email:** admin.null0@proton.me  
**Repo / proof of work:** https://github.com/AdminNull0/latch  
**Licenses:** MIT OR Apache-2.0  
**Request:** $100,000 USD · 12 months · remote  
**Track:** Open intelligence — **more secure** (open identity, capability handoff)  

---

## 1. Ambition

Spiral is already funding the open-agent stack from several sides: Goose / OI-KIT for agent loops and tools, Mesh LLM for peer inference, Goose In A Pond for local deployment, GooseBot for team workflows, MCP identity bridges, and Open Agent Passport (OAP / APort) for **pre-action authorization** — what an agent may do before a tool call runs.

What is still thin is the **peer handoff layer**: how Agent A proves who it is to Agent B, and how a short-lived capability travels between machines without a vendor account or an opaque paste.

Latch is an open, dual-licensed (MIT OR Apache-2.0) P2P SDK for that layer. Peers use Ed25519 identity, open TLS 1.3 with `peer_id` in the certificate CN, and pass **signed, scoped, expiring invites**.

Ambition for this grant: turn that lab/L1 prototype into a small public primitive that Goose-era builders can inspect, test, and optionally wire next to policy checks — so open agents do not depend on closed buses for identity and capability transfer.

---

## 2. Where Latch fits in the Spiral / Goose ecosystem

| Layer | Who already covers it | Latch’s job |
|---|---|---|
| Agent loops, tools, local models | Goose, OI-KIT, Mesh LLM | Not Latch |
| Team / product surfaces on Goose | GooseBot, Goose In A Pond | Not Latch |
| MCP auth / discovery bridges | e.g. OIDC↔MCP work | Not Latch’s core |
| **May this tool call run?** (policy before action) | Open Agent Passport / APort | Complementary |
| **Who is the peer, and what invite did they present?** | Thin today | **Latch** |

Uchi Uchibeke’s Open Agent Passport work correctly separates identity from capability limits: authenticating an agent is not enough; you must check what it is allowed to do at the moment of the call. Latch does not replace that check. Latch is the channel that carries a **cryptographic invite** between peers when the right itself must move across machines without a central hub.

Concrete picture:

1. Operator or Agent A issues a Latch invite: “peer B may use tool X until time T.”  
2. Peers open an encrypted Latch channel; B presents the invite.  
3. Separately, a policy layer such as OAP can still decide whether the eventual tool call is allowed.

Today Latch does **not** integrate OAP, Goose, MCP, or ACP. Claiming that would be dishonest. The 12-month plan builds the handoff primitive first, then publishes an honest adapter/demo path if the invite format can carry or reference policy-relevant scopes.

---

## 3. Problem

Agents already pass tools and “you may do this” between machines. That authorization usually rides:

1. **Vendor accounts and closed agent buses** — one compromised or suspended account can forge, widen, or kill every handoff.  
2. **Opaque pastes** — no cryptographic scope or expiry; anyone who copies the text can reuse it.  
3. **Dashboard trust** — peers talk because they share a login, not because they proved a short-lived invite.

Spiral’s open-intelligence notes call for privacy, agent sandboxing, **open identity and authentication**, and **cryptographic attestation**. Latch is aimed at the transport + invite half of that list.

---

## 4. How Latch solves the handoff half

| Problem piece | Latch mechanism (exists at lab/L1) |
|---|---|
| Who is the other peer? | Ed25519 identity + TLS 1.3 with `peer_id` in the certificate CN |
| What invite are they presenting? | Signed, scoped, expiring invites |
| Must there be a central hub? | Server-optional Layer 1 |
| Can others audit it? | Public Python + Node SDKs, CI, cross-lang invite vectors |

Complementary, not competing: Goose runs the agent; OAP can gate the tool call; Latch moves the peer session and the capability invite.

---

## 5. Proof of work (what exists)

Repository: https://github.com/AdminNull0/latch

Already implemented and tested:

- Python SDK/CLI and Node SDK (`@latch/sdk`)  
- Ed25519 identity, signed scoped expiring invites, length-prefixed JSON framing  
- Local two-peer demos, including TLS 1.3  
- Cross-language invite conformance (`CROSS_LANG_OK`)  
- Docker same-host two-container protocol check (`CONTAINER_E2E_OK`)  
- CI, `SECURITY.md`, testing honesty docs (L0 / L1 / L2 labels)  

How to verify quickly:

```bash
cd packages/python && pip install -e ".[dev]" && pytest -q
python ../../examples/two-peer/run_demo_tls.py

cd packages/node && npm install && npm test
node ../../examples/two-peer/run_demo_node_tls.mjs

node scripts/cross_lang_invite.mjs   # expect CROSS_LANG_OK
```

What this grant is for: moving beyond that prototype. Today’s proof is L0/L1. It is not internet NAT proof, not a production mesh, not an audit, and not an existing Goose/OAP integration.

---

## 6. Twelve-month plan

**Months 1–3 — Threat model and invite hardening**  
Publish threat model v1 aimed at capability spoofing, replay, over-broad scope, and central-bus dependency — written so it sits next to pre-action authorization work, not instead of it. Harden invite anti-replay, scope, and expiry with tests.

**Months 3–8 — Handoff profile + honest measurement**  
Define an “agent tool-handoff” profile: invite scopes, failure modes, operator notes. Measure two-network connectivity honestly, including failures. Optional relay that cannot read plaintext and is never required.

**Months 6–10 — Packaging + ecosystem demo**  
PyPI/npm install path, conformance badges, reference demo: two peers exchange one scoped tool right. Publish a short interoperability note: how a Latch invite could carry or reference policy scopes that a checker like OAP would evaluate — **only if** that mapping is real in code or fixtures, never as vaporware.

**Months 9–12 — Feedback and public report**  
Seek review from open-agent builders (Goose/MCP/identity people welcome). No fake logos. End report: what shipped, what failed, what remains.

Success signals: public threat model; CI-gated invite/security tests; installable packages; written L2 results including failures; at least one honest interoperability note or demo; a few informed external reviews.

---

## 7. Budget (estimates)

Spiral’s published grant is $100,000 for 12 months. Living stays Mexico-realistic. Most dollars go to the project.

| Category | Estimate |
|---|---:|
| Living (Mexico, ~$2,000/mo) | $24,000 |
| Compute / staging networks for L2 measurement | $22,400 |
| Tools / release infra (CI, domains, signing, packaging) | $11,750 |
| Travel (eligible stipend / practitioner meetings) | $14,600 |
| External review / contractor support | $19,850 |
| Contingency + tax/legal advisory | $7,400 |
| **Total** | **$100,000** |

Floor if only a partial award: first six months — threat model, invite hardening, one handoff profile, public report. Defer broad NAT campaign, travel, and external review.

---

## 8. Honesty boundary

I do **not** claim:

- Bitcoin, Lightning, or agent payments as the funded core  
- Field users, lab partnerships, or completed audit  
- Measured NAT hole-punch success  
- That Latch makes AI aligned or “safe”  
- Existing integration with Goose, OI-KIT, MCP, ACP, or Open Agent Passport  

I **do** claim a working pre-1.0 identity + invite channel, and a 12-month plan to make that channel useful as open infrastructure next to the Goose / pre-action-authorization ecosystem Spiral already funds.

---

## 9. Other applications (disclose)

Mozilla Fellowship LOI, Catalyst Exploratory, NLnet Restack, OTF Internet Freedom Fund Concept Note, and BlueDot Seed were submitted in December 2026. No Latch awards yet. Those tracks use different true angles. This Spiral proposal is specifically open agent identity and capability handoff for the open-intelligence stack.

---

## 10. Why me

I designed and implemented Latch to date: both SDKs, identity, invites, TLS binding, demos, Docker L1 harness, cross-lang vectors, CI, and security/testing docs. The strongest evidence is the public repo. Anyone can clone it, run the tests, and inspect the protocol without trusting this proposal.
