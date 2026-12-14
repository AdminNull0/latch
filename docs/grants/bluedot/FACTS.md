# Latch — facts for BlueDot Seed (cut-off 2026-12-14)

## Identity

- **Project:** Latch — open agent-to-agent P2P SDK (Python + Node)  
- **Repo:** https://github.com/AdminNull0/latch  
- **Licenses:** dual MIT OR Apache-2.0  
- **Applicant:** Victor Alonso Altamirano Izquierdo · Individual · Mexico · AdminNull0  
- **Contact:** admin.null0@proton.me  
- **Branch:** `grant/bluedot-seed`

## Exists today

- Python + Node SDKs: Ed25519 identity, signed scoped expiring invites, length-prefixed framing, TCP peers  
- TLS 1.3 with `peer_id` in certificate CN (lab / L1)  
- Cross-lang invite conformance (`CROSS_LANG_OK`)  
- Docker L1 same-host protocol check (`CONTAINER_E2E_OK`) — **not** two-network NAT proof  
- Server-optional Layer 1 (no mandatory central account)  
- `SECURITY.md`, CI, honest L0/L1/L2 testing docs  
- No Layer-1 project telemetry by default  

## Does not exist (do not claim)

- Partnerships with frontier labs or AI safety orgs  
- Evals showing Latch reduces catastrophic AI risk, collusion, or bio risk  
- Field deployment of agent meshes in production safety pipelines  
- Measured STUN/hole-punch success across hostile NATs  
- Completed third-party audit  
- That Latch is already an “AI safety organization” with staff/users  

## Why this is an AI-safety-relevant *surface* (hypothesis, not proof)

Agent and tool-using systems need to pass **capabilities** (who may call what, for how long) between peers. Today that often rides vendor accounts and opaque pastes. A forged or over-broad handoff is an **authorization bug** that scales with agent adoption. Latch’s existing invite model (signed, scoped, expiring) is a concrete Layer-1 primitive for that problem. BlueDot funding would test whether that primitive can become usable infrastructure for agent-security / safety-engineering workflows — measured by published threat model, profiles, tests, and early practitioner feedback — **not** by claiming alignment is solved.

## Other funding (disclose)

- Mozilla Fellowship LOI, Catalyst Exploratory, NLnet Restack, OTF IFF Concept Note — submitted Dec 2026  
- No Latch awards received yet  
- Parallel tracks use different angles (fellowship / research software / NGI / internet freedom / OSS security); this Seed Grant is specifically the **agent-capability channel** org/project start  
