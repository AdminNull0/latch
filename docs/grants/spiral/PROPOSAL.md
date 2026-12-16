# Latch — Spiral grant proposal

**Applicant:** Victor Alonso Altamirano Izquierdo (AdminNull0) · Mexico  
**Email:** admin.null0@proton.me  
**Repo / proof of work:** https://github.com/AdminNull0/latch  
**Licenses:** MIT OR Apache-2.0  
**Request:** $100,000 USD · 12 months · remote  
**Track:** Open intelligence — more secure  

---

## 1. Ambition

Open intelligence only stays open if agents can talk to each other without asking a closed lab for permission. Today the hard part is not only which model you run. It is **who the other peer is**, and **what it is allowed to do next**.

Latch is an open, dual-licensed peer-to-peer SDK for that problem. Two processes prove identity, open an encrypted channel, and pass a **signed, scoped, expiring invite**. The invite is a capability token, not an open-ended account login.

Ambition for this grant: make Latch a small public primitive that open-agent builders can inspect, test, and embed — identity + capability handoff as protocol steps, not as a SaaS ACL.

Long-term impact: if open agents become common, authorization between them should be as inspectable as an open protocol. Latch is one piece of that: cryptographic peer identity and short-lived rights, with no mandatory vendor hub.

Adoption plan: ship installable packages, conformance vectors, a scoped tool-right demo, and operator docs. Other implementers should be able to re-check Python ↔ Node invite behavior from published fixtures. I will not claim users I do not have.

---

## 2. Problem

Agents already call tools and pass work between machines. The authorization usually moves through:

1. **Vendor accounts and closed agent buses.** One compromised or suspended account can forge, widen, or kill every handoff.  
2. **Opaque pastes.** A claim like “you may run this tool” has no cryptographic scope or expiry. Anyone who copies the text can reuse it.  
3. **Shared dashboard trust.** Agent A talks to Agent B because they share a login, not because B proved it holds a short-lived invite.

As multi-agent systems scale, that is an authorization failure mode: over-broad rights, replayed credentials, spoofed peers, and a chokepoint a buggy orchestrator or an adversary can abuse.

Spiral’s own open-intelligence notes ask for stronger privacy, agent sandboxing, **open identity and authentication**, and **cryptographic attestation**. Latch is aimed at that layer.

---

## 3. How Latch solves it

| Problem piece | Latch mechanism (exists at lab/L1) |
|---|---|
| Who is the other peer? | Ed25519 identity + TLS 1.3 with `peer_id` in the certificate CN |
| What may they do? | Signed, scoped, expiring invites |
| Must there be a central hub? | Server-optional Layer 1 |
| Can others audit it? | Public Python + Node SDKs, CI, cross-lang invite vectors |

Concrete picture: operator or Agent A issues an invite — “peer B may use tool X until time T.” Peer B presents that invite. Latch checks signature, scope, and expiry over an encrypted peer channel.

Complementary, not competing: Spiral’s OI-KIT / Goose / Mesh LLM address agent loops, local models, and peer inference. Latch addresses the channel and capability handoff between peers. This proposal does **not** claim an existing OI-KIT, Goose, MCP, or ACP integration.

---

## 4. Proof of work (what exists)

Repository: https://github.com/AdminNull0/latch

Already implemented and tested:

- Python SDK/CLI and Node SDK (`@latch/sdk`)  
- Ed25519 identity, signed scoped expiring invites, length-prefixed JSON framing  
- Local two-peer demos, including TLS 1.3  
- Cross-language invite conformance (`CROSS_LANG_OK`)  
- Docker same-host two-container protocol check (`CONTAINER_E2E_OK`)  
- CI, `SECURITY.md`, testing honesty docs  

How to verify quickly:

```bash
# Python tests + TLS demo
cd packages/python && pip install -e ".[dev]" && pytest -q
python ../../examples/two-peer/run_demo_tls.py

# Node tests + TLS demo
cd packages/node && npm install && npm test
node ../../examples/two-peer/run_demo_node_tls.mjs

# Cross-language invites
node scripts/cross_lang_invite.mjs   # expect CROSS_LANG_OK
```

What this grant is for: moving beyond that prototype. Today’s proof is L0/L1. It is not internet NAT proof, not a production mesh, not an audit.

---

## 5. Twelve-month plan

**Months 1–3 — Threat model and invite hardening**  
Publish threat model v1: capability spoofing, replay, over-broad scope, central-bus dependency. Harden invite anti-replay, scope, and expiry with tests.

**Months 3–8 — Agent handoff profile and honest measurement**  
Write an “agent tool-handoff” profile: invite scopes, failure modes, operator notes. Measure two-network connectivity honestly, including failures. Optional relay that cannot read plaintext and is never required.

**Months 6–10 — Packaging**  
PyPI and npm install path, conformance badges, reference demo: two peers exchange one scoped tool right.

**Months 9–12 — Feedback and public report**  
Ask open-agent builders for review. No fake logos. End-of-grant report: what shipped, what failed, what remains.

Success signals: public threat model; CI-gated invite/security tests; installable packages; written L2 results including failures; a few informed external reviews.

---

## 6. Budget (estimates)

Spiral’s published grant is $100,000 for 12 months. Living costs stay at a Mexico-realistic cap. Most of the money goes to the project.

| Category | Estimate |
|---|---:|
| Living (Mexico, ~$2,000/mo) | $24,000 |
| Compute / staging networks for L2 measurement | $22,400 |
| Tools / release infra (CI, domains, signing, packaging) | $11,750 |
| Travel (eligible stipend / practitioner meetings) | $14,600 |
| External review / contractor support | $19,850 |
| Contingency + tax/legal advisory | $7,400 |
| **Total** | **$100,000** |

If a smaller grant is all that is available, the floor is the first six months: threat model, invite hardening, one handoff profile, and a public report. Two-network measurement, travel, and external review would wait.

---

## 7. Honesty boundary

I do **not** claim:

- Bitcoin, Lightning, or agent payments  
- Field users, lab partnerships, or completed audit  
- Measured NAT hole-punch success  
- That Latch makes AI aligned or safe  
- Integration with OI-KIT, Goose, MCP, or ACP  

I **do** claim a working pre-1.0 prototype of the identity + invite path, and a 12-month plan to make that path usable as open infrastructure.

---

## 8. Other applications (disclose)

Mozilla Fellowship LOI, Catalyst Exploratory, NLnet Restack, OTF Internet Freedom Fund Concept Note, and BlueDot Seed were submitted in December 2026. No Latch awards yet. Those tracks use different true angles. This Spiral proposal is specifically open agent identity and capability handoff.

---

## 9. Why me

I designed and implemented Latch to date: both SDKs, identity, invites, TLS binding, demos, Docker L1 harness, cross-lang vectors, CI, and security/testing docs. The strongest evidence is the public repo. Anyone can clone it, run the tests, and inspect the protocol without trusting this proposal.
