# OTF Security Lab — application draft (English)

**Lab:** Security Lab (audit / design review — not a stipend)  
**Portal:** https://apply.opentech.fund/  
**Contact:** security_lab@opentech.fund  
**Applicant:** Victor Alonso Altamirano Izquierdo · admin.null0@proton.me  
**Project:** Latch · https://github.com/AdminNull0/latch  
**Related:** Internet Freedom Fund concept note already submitted (same project)

## What we request

Early-stage **security architecture / cryptographic design review** of Latch Layer-1, with optional follow-on code review once findings are addressed:

1. Invite capability model (Ed25519-signed scoped expiring invites) — forgery, replay, attenuation  
2. TLS identity binding (`peer_id` in certificate CN) and mutual-auth gaps  
3. Framing / cross-language parser divergence (Python ↔ Node)  
4. Scope enforcement on client + server (`0.2.0`)  

Living threat model (not an audit): `docs/threat-model.md`. Disclosure: `SECURITY.md` → admin.null0@proton.me.

## Why internet freedom

Server-optional agent handoff reduces dependence on a single vendor control plane for people and organizations that need resilient tooling. We do **not** claim deployment in censored regions today.

## Honest maturity

Pre-1.0. Local/L1 TCP+TLS demos and dual SDKs ship; NAT traversal and production fleets are out of scope for this audit request. Prefer design review now over claiming a mature attack surface.

## Deliverables we accept

Published audit report after responsible disclosure window; we commit to fix critical/high findings in public releases.
