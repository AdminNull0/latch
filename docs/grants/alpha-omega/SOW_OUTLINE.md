# Month-2 co-design prep (not the intake form)

If Alpha-Omega invites Latch into Review & Co-Design (Feb 2027), the formal proposal must cover:

## Identity & licensing

- Project Latch · AdminNull0/latch · MIT OR Apache-2.0 · individual maintainer Mexico

## Current posture & criticality

- Use `FACTS.md` — early critical *surface* (capability invites), not fake install metrics  
- Never disclose unpatched sensitive vulns in the proposal  

## Desired outcomes

- Threat model v1, invite hardening, identity↔TLS binding, fuzz CI, SBOM/attestations, disclosure drill  

## Execution strategy

- Solo maintainer; start immediately after disbursement  
- Public monthly reports + beginning/middle/end blogs (AO requirement)  
- Peer roundtables with other AO grantees  

## Measurement ideas (draft for workshop)

| Outcome | Evidence |
|---|---|
| Threat model | Published markdown + issue milestones |
| Invite hardening | Tests for replay/expiry/scope; changelog |
| Identity binding | Conformance vectors proving binding property |
| Fuzzing | Corpus + CI job; crash bugs filed publicly when safe |
| Release hygiene | SBOM artifact on tags; attestation notes |
| Disclosure | Dry-run write-up + template in SECURITY.md |

Budget numbers: co-design with AO — do not invent a hard USD figure in the January intake unless the form asks.
