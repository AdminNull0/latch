# OTF IFF Concept Note — draft answers (Victor voice-check before Submit)

Category: **Technology Development**  
Estimate: **12 months** · **USD 95,000** (revisable at proposal stage)

---

## Project Title

Latch: server-optional peer channels with signed invites for resilient private communication

---

## Describe your project in 1-3 sentences.

Our project idea is to harden and ship Latch — an open dual-licensed (MIT/Apache) peer-to-peer channel with signed, scoped, expiring invites — so journalists, NGOs, and civic technologists can exchange private agent/tool handoffs without a mandatory central server that can be blocked or seized. Today we have working Python and Node SDKs with TLS 1.3 and cross-language invite checks at lab/L1 fidelity; this grant funds real two-network NAT measurement, optional relay that cannot read plaintext, packaging, and threat documentation aimed at repressive-network conditions. The main beneficiaries are practitioners who need resilient, inspectable peer connectivity rather than another hosted SaaS mesh.

---

## What problem will your project address?

In repressive environments, private coordination increasingly depends on cloud accounts, vendor agent buses, and messaging platforms that are single points of control: accounts get suspended, APIs get geo-blocked, and metadata concentrates in places adversaries already watch. AI-assisted tooling makes this worse when “work done” claims move as opaque pastes through the same chokepoints.

What change is needed: a **small, open, server-optional Layer-1 channel** where peers prove identity cryptographically, grant short-lived capabilities via signed invites, and can keep talking when a central host is hostile or unreachable — without claiming that Latch already punches every NAT or replaces Tor.

If unaddressed: more civic and journalistic workflows inherit SaaS surveillance and kill-switch risk precisely as agent tooling spreads. Latch contributes by making the invite + encrypted peer path open, dual-licensed, and honestly tested (L0/L1 today; L2 NAT as funded work).

We do **not** claim current field deployment in censored countries. The problem statement comes from documented platform/account chokepoints in internet-freedom literature and from the architecture of Latch itself (server-optional by design).

---

## If this project is funded, what form will it take?

**Technology Development** — open-source protocol/SDK improvements from working prototype toward deployable tooling for internet-freedom practitioners (security, usability, NAT resilience, docs).

---

## Give a brief overview of the activities in this project.

**Objective 1 — Threat model + invite hardening (months 1–3)**  
Activity 1.1: Publish threat model v1 aimed at repression/censorship adversaries (no unpatched 0-day dumps).  
Activity 1.2: Harden invite lifecycle (anti-replay, scope/expiry enforcement).  
Deliverable: public threat note + tests.

**Objective 2 — Two-network NAT harness + optional relay (months 3–8)**  
Activity 2.1: Measure STUN/hole-punch across two real networks; document failures.  
Activity 2.2: Optional store-and-forward / relay that cannot read plaintext; never a required hub.  
Deliverable: L2 measurement report + relay MVP docs.

**Objective 3 — Cross-lang conformance + packaging (months 6–10)**  
Activity 3.1: Expand Python↔Node vectors; CI gates.  
Activity 3.2: PyPI/npm + five-minute install for practitioners.  
Deliverable: installable packages + conformance badges.

**Objective 4 — Practitioner docs + responsible release (months 9–12)**  
Activity 4.1: Guides for NGOs/journalism technologists; honest L0/L1/L2 labeling.  
Activity 4.2: Disclosure process drill + release hygiene.  
Deliverable: curriculum-style docs + tagged open release.

Who does the work: Victor Altamirano (lead). Unpaid reviewers welcome.

---

## Are there similar projects that exist already? How is yours different or complementary?

| Project | Relation |
|---|---|
| **Tor / onion services** | Strong censorship resistance; different UX/latency. Latch is a short-lived capability invite + peer channel, not a Tor replacement. Complementary. |
| **libp2p** | Excellent modular transports; join model is “a node exists,” not scoped expiring invites for agent/tool handoffs. |
| **WebRTC** | Browser NAT traversal; Latch targets native/CLI peers and invite-scoped authorization. |
| **Matrix / XMPP** | Federated messaging with servers; Latch is server-optional Layer 1. |
| **VPNs / WireGuard** | Host tunnels; not capability invites between short-lived peers. |

Gap: open, dual-language **signed capability invites** + honest L2 measurement for private handoffs. Collaboration: publish vectors so others can reimplement; propose solid pieces upstream later without requiring a fork of libp2p/Tor.

Links: https://github.com/AdminNull0/latch · https://www.torproject.org/ · https://libp2p.io/

---

## How long do you estimate activities will take?

**12 months** (revisable at proposal stage).

---

## How much funding do you estimate you will need? (USD)

**95000** (revisable). Rough sketch: engineering ~$70k · measurement infra/VPS ~$5k · docs/comms ~$10k · overhead/contingency ~$10k.

---

## Who would benefit from this project?

Primary: **civic technologists, digital-security trainers, and journalists’ technical counterparts** who need private peer channels that are not owned by a single vendor — especially when deploying AI-assisted research or documentation workflows that must cross machines without a killable cloud account.

Secondary: open-source implementers who can adopt published invite/framing vectors.

We are **not** claiming current user research inside a specific repressed country. Relevance is architectural (server-optional Layer 1) plus planned practitioner docs; Stage-2 proposal should add concrete partner feedback if invited.

Unacceptable answer avoided: “benefits everyone.”

---

## Where are your intended users, or audiences located?

Global focus with priority on practitioners supporting people in **high-censorship / high-surveillance contexts** (as defined by OTF remit). Applicant based in **Mexico (Latin America & Caribbean / UN M49)**. Exact country targeting for Stage-2 should be refined with partners — Concept Note stays honest that field geography is aspirational until L2 + docs land.

---

## Contact

| Field | Value |
|---|---|
| Name | Victor Altamirano (or Latch) |
| Email | admin.null0@proton.me |

---

## Why are you the right people?

Independent engineer (AdminNull0, Mexico). Built Latch’s Python and Node surfaces, TLS path, cross-lang vectors, Docker L1 harness, and CI. Prior open systems shipping under dual open licenses; security-policy and no-mocks discipline. Solo Concept Note; collaborators welcome. Direct lived experience of platform lock-in as a Global South maintainer — not a claim of operating inside a named censored jurisdiction today.
