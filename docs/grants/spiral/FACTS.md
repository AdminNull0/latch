# Latch — facts for Spiral (cut-off 2026-12-15)

## Identity

- **Project:** Latch — open agent-to-agent P2P SDK (Python + Node)  
- **Repo:** https://github.com/AdminNull0/latch  
- **Licenses:** dual MIT OR Apache-2.0  
- **Applicant:** Victor Alonso Altamirano Izquierdo · Individual · Mexico · AdminNull0  
- **Contact:** admin.null0@proton.me  
- **Branch:** `grant/spiral-ai`

## Exists today

- Python + Node SDKs: Ed25519 identity, signed scoped expiring invites, length-prefixed framing, TCP peers  
- Local two-peer demos (cleartext lab + TLS 1.3)  
- TLS 1.3 with `peer_id` in certificate CN (lab / L1)  
- Cross-lang invite conformance (`CROSS_LANG_OK`)  
- Docker L1 same-host protocol check (`CONTAINER_E2E_OK`) — **not** two-network NAT proof  
- Server-optional Layer 1 (no mandatory central account)  
- `SECURITY.md`, CI, honest L0/L1/L2 testing docs  
- No Layer-1 project telemetry by default  

## Does not exist (do not claim)

- Bitcoin / Lightning / agent-payment integration  
- Integration with Spiral OI-KIT, Goose, MCP, or ACP  
- Measured STUN/hole-punch success across hostile NATs  
- Field users, production agent meshes, lab partnerships  
- Completed third-party audit  
- That Latch already makes open intelligence “safe”

## Why this matches Spiral’s open-intelligence security list

Spiral’s live AI grantees already cover Goose deployments, Goose team tooling, MCP identity bridges, and Open Agent Passport (pre-action authorization). What remains thin is the **peer handoff**: cryptographic identity between machines plus a signed scoped expiring invite, without a vendor hub.

Latch already implements that Layer-1 primitive at lab/L1. It does **not** replace OAP’s “may this tool call run?” check, and it does **not** yet integrate Goose/MCP/OAP. Spiral funding would harden and package the handoff layer so open-agent builders can use it next to those projects.

## Other funding (disclose)

- Mozilla Fellowship LOI, Catalyst Exploratory, NLnet Restack, OTF IFF Concept Note, BlueDot Seed — submitted Dec 2026  
- No Latch awards received yet  
- Parallel tracks use different true angles; this Spiral grant is specifically **open agent identity and capability handoff**
